package wr;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * World Racing server: one port, REST for accounts, WebSocket for presence,
 * rooms and the live race stream. No external dependencies.
 */
public final class Server {

    static final Map<String, User> USERS = new ConcurrentHashMap<>();      // email -> user
    static final Map<String, Room> ROOMS = new ConcurrentHashMap<>();      // room id -> room
    static final Map<String, Conn> ONLINE = new ConcurrentHashMap<>();     // email -> conn
    static byte[] secret;
    static File dataDir;

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));
        dataDir = new File(System.getenv().getOrDefault("DATA_DIR", "data"));
        if (!dataDir.exists()) dataDir.mkdirs();
        loadSecret();
        loadUsers();
        ServerSocket server = new ServerSocket(port);
        System.out.println("World Racing server listening on " + port);
        ExecutorService pool = Executors.newCachedThreadPool();
        while (true) {
            Socket s = server.accept();
            pool.submit(() -> handle(s));
        }
    }

    // ---------------------------------------------------------------- storage

    static void loadSecret() throws IOException {
        File f = new File(dataDir, "secret.bin");
        if (f.exists()) {
            secret = java.nio.file.Files.readAllBytes(f.toPath());
        } else {
            secret = new byte[32];
            new SecureRandom().nextBytes(secret);
            java.nio.file.Files.write(f.toPath(), secret);
        }
    }

    @SuppressWarnings("unchecked")
    static synchronized void loadUsers() {
        File f = new File(dataDir, "users.json");
        if (!f.exists()) return;
        try {
            String text = new String(java.nio.file.Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
            Map<String, Object> root = Json.obj(text);
            for (Map.Entry<String, Object> e : root.entrySet()) {
                Map<String, Object> m = (Map<String, Object>) e.getValue();
                User u = new User();
                u.email = e.getKey();
                u.salt = str(m.get("salt"));
                u.hash = str(m.get("hash"));
                u.username = str(m.get("username"));
                u.createdAt = num(m.get("createdAt"));
                USERS.put(u.email, u);
            }
        } catch (Exception e) {
            System.out.println("users.json load failed: " + e);
        }
    }

    static synchronized void saveUsers() {
        Map<String, Object> root = new LinkedHashMap<>();
        for (User u : USERS.values()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("salt", u.salt);
            m.put("hash", u.hash);
            m.put("username", u.username);
            m.put("createdAt", u.createdAt);
            root.put(u.email, m);
        }
        try {
            java.nio.file.Files.write(new File(dataDir, "users.json").toPath(),
                    Json.write(root).getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            System.out.println("users.json save failed: " + e);
        }
    }

    static String str(Object o) { return o == null ? "" : String.valueOf(o); }
    static long num(Object o) { return o instanceof Number ? ((Number) o).longValue() : 0L; }

    // ---------------------------------------------------------------- models

    static final class User {
        String email, salt, hash, username;
        long createdAt;
        boolean banned;
    }

    static final class Conn {
        Socket socket;
        OutputStream out;
        String email;
        String username;
        String room = "";
        boolean muted;
        boolean closed;
        final Object writeLock = new Object();
        final AtomicLong lastSeen = new AtomicLong(System.currentTimeMillis());
    }

    static final class Room {
        String id;
        String name;
        String owner;
        boolean locked;
        boolean paused;
        boolean isPrivate;
        int maxPlayers = 6;
        final Map<String, Conn> members = new LinkedHashMap<>();
        final Set<String> banned = ConcurrentHashMap.newKeySet();
        final Set<String> muted = ConcurrentHashMap.newKeySet();
        long createdAt = System.currentTimeMillis();
        String raceState = "waiting";
        long raceStartAt;
    }

    // ---------------------------------------------------------------- http/ws

    static void handle(Socket socket) {
        try {
            socket.setSoTimeout(0);
            InputStream in = new BufferedInputStream(socket.getInputStream());
            OutputStream out = new BufferedOutputStream(socket.getOutputStream());

            String requestLine = readLine(in);
            if (requestLine == null || requestLine.isEmpty()) { socket.close(); return; }
            String[] parts = requestLine.split(" ");
            String method = parts.length > 0 ? parts[0] : "GET";
            String path = parts.length > 1 ? parts[1] : "/";

            Map<String, String> headers = new LinkedHashMap<>();
            String line;
            while ((line = readLine(in)) != null && !line.isEmpty()) {
                int c = line.indexOf(':');
                if (c > 0) headers.put(line.substring(0, c).trim().toLowerCase(), line.substring(c + 1).trim());
            }

            String upgrade = headers.getOrDefault("upgrade", "");
            if ("websocket".equalsIgnoreCase(upgrade)) {
                websocket(socket, in, out, headers, path);
                return;
            }

            int len = (int) parseLong(headers.getOrDefault("content-length", "0"));
            byte[] body = new byte[Math.max(0, len)];
            int read = 0;
            while (read < body.length) {
                int r = in.read(body, read, body.length - read);
                if (r < 0) break;
                read += r;
            }
            String payload = new String(body, StandardCharsets.UTF_8);
            String response = route(method, path, payload, headers);
            if (response.startsWith("REDIRECT:")) {
                String location = response.substring(9);
                String head = "HTTP/1.1 302 Found\r\nLocation: " + location
                        + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                out.write(head.getBytes(StandardCharsets.UTF_8));
                out.flush();
                socket.close();
                return;
            }
            byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
            String head = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n"
                    + "Content-Length: " + bytes.length + "\r\nAccess-Control-Allow-Origin: *\r\n"
                    + "Connection: close\r\n\r\n";
            out.write(head.getBytes(StandardCharsets.UTF_8));
            out.write(bytes);
            out.flush();
            socket.close();
        } catch (Exception e) {
            try { socket.close(); } catch (Exception ignored) { }
        }
    }

    static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) >= 0) {
            if (c == '\n') break;
            if (c != '\r') buf.write(c);
            if (buf.size() > 8192) break;
        }
        if (c < 0 && buf.size() == 0) return null;
        return buf.toString(StandardCharsets.UTF_8);
    }

    static long parseLong(String s) {
        try { return Long.parseLong(s.trim()); } catch (Exception e) { return 0; }
    }

    // ---------------------------------------------------------------- REST

    static String route(String method, String path, String body, Map<String, String> headers) {
        Map<String, Object> res = new LinkedHashMap<>();
        try {
            String p = path.split("\\?")[0];
            if (p.equals("/api/health")) {
                res.put("ok", true);
                res.put("users", USERS.size());
                res.put("rooms", ROOMS.size());
                res.put("online", ONLINE.size());
                res.put("time", System.currentTimeMillis());
                return Json.write(res);
            }
            if (p.equals("/api/register") && method.equals("POST")) return register(body);
            if (p.equals("/api/login") && method.equals("POST")) return login(body);
            if (p.equals("/api/me")) return me(bearer(headers));
            if (p.equals("/oauth/start")) return oauthStart(path);
            if (p.equals("/oauth2callback")) return oauthCallback(path);
            res.put("ok", false);
            res.put("error", "not_found");
            return Json.write(res);
        } catch (Exception e) {
            res.clear();
            res.put("ok", false);
            res.put("error", "server_error");
            res.put("detail", String.valueOf(e));
            return Json.write(res);
        }
    }

    static String bearer(Map<String, String> headers) {
        String a = headers.getOrDefault("authorization", "");
        if (a.toLowerCase().startsWith("bearer ")) return a.substring(7).trim();
        return "";
    }

    static String register(String body) {
        Map<String, Object> in = Json.obj(body);
        String email = str(in.get("email")).trim().toLowerCase();
        String password = str(in.get("password"));
        String username = str(in.get("username")).trim();
        Map<String, Object> res = new LinkedHashMap<>();
        if (!email.matches("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$")) {
            res.put("ok", false); res.put("error", "bad_email"); return Json.write(res);
        }
        if (password.length() < 6) {
            res.put("ok", false); res.put("error", "short_password"); return Json.write(res);
        }
        if (USERS.containsKey(email)) {
            res.put("ok", false); res.put("error", "email_exists"); return Json.write(res);
        }
        User u = new User();
        u.email = email;
        u.salt = randomHex(16);
        u.hash = hash(u.salt, password);
        u.username = username.isEmpty() ? email.substring(0, Math.min(4, email.indexOf('@') > 0 ? email.indexOf('@') : 4)) : username;
        u.createdAt = System.currentTimeMillis();
        USERS.put(email, u);
        saveUsers();
        res.put("ok", true);
        res.put("token", token(email));
        res.put("username", u.username);
        res.put("email", u.email);
        return Json.write(res);
    }

    static String login(String body) {
        Map<String, Object> in = Json.obj(body);
        String email = str(in.get("email")).trim().toLowerCase();
        String password = str(in.get("password"));
        Map<String, Object> res = new LinkedHashMap<>();
        User u = USERS.get(email);
        if (u == null) { res.put("ok", false); res.put("error", "no_account"); return Json.write(res); }
        if (u.banned) { res.put("ok", false); res.put("error", "banned"); return Json.write(res); }
        if (!u.hash.equals(hash(u.salt, password))) {
            res.put("ok", false); res.put("error", "bad_password"); return Json.write(res);
        }
        res.put("ok", true);
        res.put("token", token(email));
        res.put("username", u.username);
        res.put("email", u.email);
        return Json.write(res);
    }

    static String me(String token) {
        Map<String, Object> res = new LinkedHashMap<>();
        String email = verify(token);
        if (email == null) { res.put("ok", false); res.put("error", "unauthorized"); return Json.write(res); }
        User u = USERS.get(email);
        res.put("ok", true);
        res.put("email", email);
        res.put("username", u == null ? "" : u.username);
        res.put("online", ONLINE.containsKey(email));
        res.put("room", ONLINE.containsKey(email) ? ONLINE.get(email).room : "");
        return Json.write(res);
    }

    // ---------------------------------------------------------------- google oauth

    static String oauthStart(String path) {
        String clientId = System.getenv().getOrDefault("GOOGLE_CLIENT_ID", "");
        if (clientId.isEmpty()) return "REDIRECT:https://world-racing-server.onrender.com/oauth-error";
        String redirect = "https://world-racing-server.onrender.com/oauth2callback";
        String url = "https://accounts.google.com/o/oauth2/v2/auth"
                + "?client_id=" + urlEnc(clientId)
                + "&redirect_uri=" + urlEnc(redirect)
                + "&response_type=code&scope=" + urlEnc("openid email profile")
                + "&prompt=select_account&access_type=online"
                + "&state=" + randomHex(8);
        return "REDIRECT:" + url;
    }

    static String oauthCallback(String path) {
        String query = path.contains("?") ? path.substring(path.indexOf('?') + 1) : "";
        String code = "";
        for (String kv : query.split("&")) {
            if (kv.startsWith("code=")) code = urlDec(kv.substring(5));
        }
        String clientId = System.getenv().getOrDefault("GOOGLE_CLIENT_ID", "");
        String clientSecret = System.getenv().getOrDefault("GOOGLE_CLIENT_SECRET", "");
        if (code.isEmpty() || clientId.isEmpty() || clientSecret.isEmpty()) {
            return "REDIRECT:worldracing://auth?error=oauth_not_configured";
        }
        try {
            String form = "code=" + urlEnc(code)
                    + "&client_id=" + urlEnc(clientId)
                    + "&client_secret=" + urlEnc(clientSecret)
                    + "&redirect_uri=" + urlEnc("https://world-racing-server.onrender.com/oauth2callback")
                    + "&grant_type=authorization_code";
            java.net.HttpURLConnection c = (java.net.HttpURLConnection)
                    new java.net.URL("https://oauth2.googleapis.com/token").openConnection();
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            c.setConnectTimeout(15000);
            c.setReadTimeout(15000);
            c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
            c.getOutputStream().write(form.getBytes(StandardCharsets.UTF_8));
            java.io.InputStream is = c.getResponseCode() < 300 ? c.getInputStream() : c.getErrorStream();
            java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) > 0) bo.write(buf, 0, n);
            is.close();
            Map<String, Object> tokenResp = Json.obj(new String(bo.toByteArray(), StandardCharsets.UTF_8));
            String idToken = str(tokenResp.get("id_token"));
            if (idToken.isEmpty()) return "REDIRECT:worldracing://auth?error=token_exchange_failed";
            String[] parts = idToken.split("\\.");
            if (parts.length < 2) return "REDIRECT:worldracing://auth?error=bad_token";
            String payloadJson = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
            Map<String, Object> claims = Json.obj(payloadJson);
            String email = str(claims.get("email")).toLowerCase();
            if (email.isEmpty()) return "REDIRECT:worldracing://auth?error=no_email";
            User u = USERS.get(email);
            if (u == null) {
                u = new User();
                u.email = email;
                u.salt = randomHex(16);
                u.hash = randomHex(32);
                String name = str(claims.get("name"));
                u.username = name.isEmpty() ? email.substring(0, Math.min(4, email.indexOf('@') > 0 ? email.indexOf('@') : 4)) : name.replaceAll("\\s+", "");
                u.createdAt = System.currentTimeMillis();
                USERS.put(email, u);
                saveUsers();
            }
            return "REDIRECT:worldracing://auth?token=" + urlEnc(token(email));
        } catch (Exception e) {
            return "REDIRECT:worldracing://auth?error=oauth_failed";
        }
    }

    static String urlEnc(String s) {
        try { return java.net.URLEncoder.encode(s, "UTF-8"); } catch (Exception e) { return s; }
    }

    static String urlDec(String s) {
        try { return java.net.URLDecoder.decode(s, "UTF-8"); } catch (Exception e) { return s; }
    }

    // ---------------------------------------------------------------- tokens

    static String token(String email) {
        long exp = System.currentTimeMillis() + 1000L * 60 * 60 * 24 * 30;
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("email", email);
        payload.put("exp", exp);
        String body = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(Json.write(payload).getBytes(StandardCharsets.UTF_8));
        return body + "." + hmac(body);
    }

    static String verify(String token) {
        if (token == null || !token.contains(".")) return null;
        int dot = token.lastIndexOf('.');
        String body = token.substring(0, dot);
        String sig = token.substring(dot + 1);
        if (!hmac(body).equals(sig)) return null;
        try {
            Map<String, Object> payload = Json.obj(new String(Base64.getUrlDecoder().decode(body), StandardCharsets.UTF_8));
            if (num(payload.get("exp")) < System.currentTimeMillis()) return null;
            return str(payload.get("email"));
        } catch (Exception e) {
            return null;
        }
    }

    static String hmac(String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            return "";
        }
    }

    static String hash(String salt, String password) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return hex(md.digest((salt + ":" + password).getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            return "";
        }
    }

    static String randomHex(int n) {
        byte[] b = new byte[n];
        new SecureRandom().nextBytes(b);
        return hex(b);
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    // ---------------------------------------------------------------- websocket

    static void websocket(Socket socket, InputStream in, OutputStream out,
                          Map<String, String> headers, String path) throws Exception {
        String key = headers.get("sec-websocket-key");
        if (key == null) { socket.close(); return; }
        String accept = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-1").digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.UTF_8)));
        String response = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                + "Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n";
        out.write(response.getBytes(StandardCharsets.UTF_8));
        out.flush();

        String query = path.contains("?") ? path.substring(path.indexOf('?') + 1) : "";
        String token = "";
        for (String kv : query.split("&")) {
            if (kv.startsWith("token=")) token = URLDecoder.decode(kv.substring(6), "UTF-8");
        }
        String email = verify(token);
        if (email == null) { writeFrame(out, 0x8, new byte[0]); socket.close(); return; }

        Conn conn = new Conn();
        conn.socket = socket;
        conn.out = out;
        conn.email = email;
        User u = USERS.get(email);
        conn.username = u == null ? email : u.username;

        Conn old = ONLINE.put(email, conn);
        if (old != null) { try { old.socket.close(); } catch (Exception ignored) { } }

        Map<String, Object> hello = new LinkedHashMap<>();
        hello.put("type", "hello");
        hello.put("username", conn.username);
        hello.put("email", email);
        hello.put("serverTime", System.currentTimeMillis());
        send(conn, hello);
        broadcastPresence();

        try {
            while (!conn.closed) {
                Frame f = readFrame(in);
                if (f == null) break;
                if (f.opcode == 0x8) break;
                if (f.opcode == 0x9) { writeFrame(out, 0xA, f.payload); continue; }
                if (f.opcode == 0x1) onMessage(conn, new String(f.payload, StandardCharsets.UTF_8));
            }
        } catch (Exception e) {
            System.out.println("ws loop error: " + e);
            e.printStackTrace();
        } finally {
            leaveRoom(conn, true);
            ONLINE.remove(email, conn);
            broadcastPresence();
            try { socket.close(); } catch (Exception ignored) { }
        }
    }

    static final class Frame {
        int opcode;
        byte[] payload;
    }

    static Frame readFrame(InputStream in) throws IOException {
        int b0 = in.read();
        if (b0 < 0) return null;
        int b1 = in.read();
        if (b1 < 0) return null;
        Frame f = new Frame();
        f.opcode = b0 & 0x0F;
        boolean masked = (b1 & 0x80) != 0;
        long len = b1 & 0x7F;
        if (len == 126) {
            len = ((in.read() & 0xFF) << 8) | (in.read() & 0xFF);
        } else if (len == 127) {
            len = 0;
            for (int k = 0; k < 8; k++) len = (len << 8) | (in.read() & 0xFF);
        }
        byte[] mask = new byte[4];
        if (masked) {
            int r = 0;
            while (r < 4) { int x = in.read(mask, r, 4 - r); if (x < 0) return null; r += x; }
        }
        byte[] payload = new byte[(int) len];
        int read = 0;
        while (read < payload.length) {
            int r = in.read(payload, read, payload.length - read);
            if (r < 0) return null;
            read += r;
        }
        if (masked) for (int k = 0; k < payload.length; k++) payload[k] ^= mask[k % 4];
        f.payload = payload;
        return f;
    }

    static void writeFrame(OutputStream out, int opcode, byte[] payload) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        buf.write(0x80 | opcode);
        int len = payload.length;
        if (len < 126) {
            buf.write(len);
        } else if (len < 65536) {
            buf.write(126);
            buf.write((len >> 8) & 0xFF);
            buf.write(len & 0xFF);
        } else {
            buf.write(127);
            for (int k = 7; k >= 0; k--) buf.write((int) ((long) len >> (8 * k)) & 0xFF);
        }
        buf.write(payload);
        out.write(buf.toByteArray());
        out.flush();
    }

    static void send(Conn c, Map<String, Object> message) {
        if (c == null || c.closed) return;
        try {
            synchronized (c.writeLock) {
                writeFrame(c.out, 0x1, Json.write(message).getBytes(StandardCharsets.UTF_8));
            }
        } catch (Exception e) {
            c.closed = true;
        }
    }

    // ---------------------------------------------------------------- protocol

    static void onMessage(Conn c, String text) {
        Map<String, Object> m = Json.obj(text);
        String type = str(m.get("type"));
        c.lastSeen.set(System.currentTimeMillis());
        switch (type) {
            case "ping": {
                Map<String, Object> pong = new LinkedHashMap<>();
                pong.put("type", "pong");
                pong.put("serverTime", System.currentTimeMillis());
                pong.put("clientTime", m.get("t"));
                send(c, pong);
                break;
            }
            case "room.create": createRoom(c, m); break;
            case "room.join": joinRoom(c, str(m.get("room"))); break;
            case "room.leave": leaveRoom(c, true); break;
            case "room.list": listRooms(c); break;
            case "room.chat": chat(c, str(m.get("text"))); break;
            case "room.start": startRace(c); break;
            case "room.pause": pauseRace(c, m.get("paused") == Boolean.TRUE); break;
            case "room.kick": adminKick(c, str(m.get("target"))); break;
            case "room.ban": adminBan(c, str(m.get("target"))); break;
            case "room.mute": adminMute(c, str(m.get("target")), m.get("muted") == Boolean.TRUE); break;
            case "room.lock": adminLock(c, m.get("locked") == Boolean.TRUE); break;
            case "room.transfer": adminTransfer(c, str(m.get("target"))); break;
            case "room.settings": adminSettings(c, m); break;
            case "state": relayState(c, m); break;
            case "event": relayEvent(c, m); break;
            case "presence": broadcastPresence(); break;
            default: break;
        }
    }

    static void createRoom(Conn c, Map<String, Object> m) {
        if (!c.room.isEmpty()) leaveRoom(c, true);
        Room r = new Room();
        r.id = randomHex(4);
        r.name = str(m.get("name")).isEmpty() ? "غرفة " + r.id : str(m.get("name"));
        r.owner = c.username;
        r.isPrivate = m.get("private") == Boolean.TRUE;
        r.maxPlayers = (int) Math.max(2, Math.min(12, num(m.get("maxPlayers")) == 0 ? 6 : num(m.get("maxPlayers"))));
        ROOMS.put(r.id, r);
        joinRoom(c, r.id);
    }

    static void joinRoom(Conn c, String roomId) {
        Room r = ROOMS.get(roomId);
        Map<String, Object> res = new LinkedHashMap<>();
        if (r == null) { res.put("type", "error"); res.put("error", "no_room"); send(c, res); return; }
        if (r.banned.contains(c.username)) { res.put("type", "error"); res.put("error", "banned"); send(c, res); return; }
        if (r.locked && !r.owner.equals(c.username)) { res.put("type", "error"); res.put("error", "locked"); send(c, res); return; }
        if (r.members.size() >= r.maxPlayers && !r.members.containsKey(c.username)) {
            res.put("type", "error"); res.put("error", "full"); send(c, res); return;
        }
        if (!c.room.isEmpty()) leaveRoom(c, true);
        c.room = r.id;
        r.members.put(c.username, c);
        res.put("type", "room.joined");
        res.put("room", r.id);
        res.put("name", r.name);
        res.put("owner", r.owner);
        res.put("locked", r.locked);
        res.put("maxPlayers", r.maxPlayers);
        send(c, res);
        broadcastRoom(r, roomInfo(r), null);
    }

    static Map<String, Object> roomInfo(Room r) {
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("type", "room.info");
        info.put("room", r.id);
        info.put("name", r.name);
        info.put("owner", r.owner);
        info.put("locked", r.locked);
        info.put("paused", r.paused);
        info.put("maxPlayers", r.maxPlayers);
        info.put("raceState", r.raceState);
        info.put("raceStartAt", r.raceStartAt);
        List<Object> players = new ArrayList<>();
        for (Conn c : r.members.values()) {
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("username", c.username);
            p.put("muted", r.muted.contains(c.username));
            players.add(p);
        }
        info.put("players", players);
        return info;
    }

    static void leaveRoom(Conn c, boolean announce) {
        if (c.room.isEmpty()) return;
        Room r = ROOMS.get(c.room);
        c.room = "";
        if (r == null) return;
        r.members.remove(c.username);
        if (r.members.isEmpty()) {
            ROOMS.remove(r.id);
            return;
        }
        if (r.owner.equals(c.username)) {
            String next = r.members.keySet().iterator().next();
            r.owner = next;
        }
        if (announce) broadcastRoom(r, roomInfo(r), null);
    }

    static void listRooms(Conn c) {
        List<Object> rooms = new ArrayList<>();
        for (Room r : ROOMS.values()) {
            if (r.isPrivate) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("room", r.id);
            m.put("name", r.name);
            m.put("owner", r.owner);
            m.put("players", r.members.size());
            m.put("maxPlayers", r.maxPlayers);
            m.put("locked", r.locked);
            m.put("raceState", r.raceState);
            rooms.add(m);
        }
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("type", "room.list");
        res.put("rooms", rooms);
        send(c, res);
    }

    static void chat(Conn c, String text) {
        Room r = ROOMS.get(c.room);
        if (r == null || text.isEmpty()) return;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "room.chat");
        m.put("from", c.username);
        m.put("text", text.length() > 400 ? text.substring(0, 400) : text);
        m.put("at", System.currentTimeMillis());
        broadcastRoom(r, m, null);
    }

    static void startRace(Conn c) {
        Room r = ROOMS.get(c.room);
        if (r == null) return;
        if (!r.owner.equals(c.username)) { error(c, "not_owner"); return; }
        r.raceState = "countdown";
        r.raceStartAt = System.currentTimeMillis() + 4000;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "race.start");
        m.put("startAt", r.raceStartAt);
        m.put("serverTime", System.currentTimeMillis());
        broadcastRoom(r, m, null);
        broadcastRoom(r, roomInfo(r), null);
    }

    static void pauseRace(Conn c, boolean paused) {
        Room r = ROOMS.get(c.room);
        if (r == null || !r.owner.equals(c.username)) return;
        r.paused = paused;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "race.pause");
        m.put("paused", paused);
        broadcastRoom(r, m, null);
    }

    static void adminKick(Conn c, String target) {
        Room r = ROOMS.get(c.room);
        if (r == null || !r.owner.equals(c.username) || target.equals(c.username)) return;
        Conn t = r.members.get(target);
        if (t != null) {
            error(t, "kicked");
            leaveRoom(t, true);
        }
    }

    static void adminBan(Conn c, String target) {
        Room r = ROOMS.get(c.room);
        if (r == null || !r.owner.equals(c.username) || target.equals(c.username)) return;
        r.banned.add(target);
        adminKick(c, target);
    }

    static void adminMute(Conn c, String target, boolean muted) {
        Room r = ROOMS.get(c.room);
        if (r == null || !r.owner.equals(c.username)) return;
        if (muted) r.muted.add(target); else r.muted.remove(target);
        broadcastRoom(r, roomInfo(r), null);
    }

    static void adminLock(Conn c, boolean locked) {
        Room r = ROOMS.get(c.room);
        if (r == null || !r.owner.equals(c.username)) return;
        r.locked = locked;
        broadcastRoom(r, roomInfo(r), null);
    }

    static void adminTransfer(Conn c, String target) {
        Room r = ROOMS.get(c.room);
        if (r == null || !r.owner.equals(c.username) || !r.members.containsKey(target)) return;
        r.owner = target;
        broadcastRoom(r, roomInfo(r), null);
    }

    static void adminSettings(Conn c, Map<String, Object> m) {
        Room r = ROOMS.get(c.room);
        if (r == null || !r.owner.equals(c.username)) return;
        if (m.containsKey("name")) r.name = str(m.get("name"));
        if (m.containsKey("maxPlayers")) r.maxPlayers = (int) Math.max(2, Math.min(12, num(m.get("maxPlayers"))));
        if (m.containsKey("private")) r.isPrivate = m.get("private") == Boolean.TRUE;
        broadcastRoom(r, roomInfo(r), null);
    }

    static void relayState(Conn c, Map<String, Object> m) {
        Room r = ROOMS.get(c.room);
        if (r == null) return;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("type", "state");
        out.put("from", c.username);
        out.put("d", m.get("d"));
        out.put("s", m.get("s"));
        out.put("lane", m.get("lane"));
        out.put("rpm", m.get("rpm"));
        out.put("gear", m.get("gear"));
        out.put("t", System.currentTimeMillis());
        broadcastRoom(r, out, c);
    }

    static void relayEvent(Conn c, Map<String, Object> m) {
        Room r = ROOMS.get(c.room);
        if (r == null) return;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("type", "event");
        out.put("from", c.username);
        out.put("event", m.get("event"));
        out.put("value", m.get("value"));
        out.put("t", System.currentTimeMillis());
        broadcastRoom(r, out, null);
    }

    static void error(Conn c, String code) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "error");
        m.put("error", code);
        send(c, m);
    }

    static void broadcastRoom(Room r, Map<String, Object> message, Conn except) {
        for (Conn c : r.members.values()) {
            if (c != except) send(c, message);
        }
    }

    static void broadcastPresence() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "presence");
        List<Object> list = new ArrayList<>();
        for (Conn c : ONLINE.values()) {
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("username", c.username);
            p.put("room", c.room);
            list.add(p);
        }
        m.put("online", list);
        for (Conn c : ONLINE.values()) send(c, m);
    }

    /** Nested minimal JSON reader/writer. */
    static final class Json {


    private final String s;
    private int i;

    private Json(String s) { this.s = s; }

    public static Object parse(String text) {
        Json p = new Json(text);
        p.ws();
        Object v = p.value();
        return v;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> obj(String text) {
        Object v = parse(text);
        return v instanceof Map ? (Map<String, Object>) v : new LinkedHashMap<>();
    }

    private void ws() {
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
    }

    private Object value() {
        ws();
        if (i >= s.length()) return null;
        char c = s.charAt(i);
        if (c == '{') return object();
        if (c == '[') return array();
        if (c == '"') return string();
        if (c == 't') { i += 4; return Boolean.TRUE; }
        if (c == 'f') { i += 5; return Boolean.FALSE; }
        if (c == 'n') { i += 4; return null; }
        return number();
    }

    private Map<String, Object> object() {
        Map<String, Object> map = new LinkedHashMap<>();
        i++;
        ws();
        if (i < s.length() && s.charAt(i) == '}') { i++; return map; }
        while (i < s.length()) {
            ws();
            String k = string();
            ws();
            if (i < s.length() && s.charAt(i) == ':') i++;
            map.put(k, value());
            ws();
            if (i < s.length() && s.charAt(i) == ',') { i++; continue; }
            if (i < s.length() && s.charAt(i) == '}') { i++; break; }
            break;
        }
        return map;
    }

    private List<Object> array() {
        List<Object> list = new ArrayList<>();
        i++;
        ws();
        if (i < s.length() && s.charAt(i) == ']') { i++; return list; }
        while (i < s.length()) {
            list.add(value());
            ws();
            if (i < s.length() && s.charAt(i) == ',') { i++; continue; }
            if (i < s.length() && s.charAt(i) == ']') { i++; break; }
            break;
        }
        return list;
    }

    private String string() {
        StringBuilder sb = new StringBuilder();
        if (i < s.length() && s.charAt(i) == '"') i++;
        while (i < s.length()) {
            char c = s.charAt(i++);
            if (c == '"') break;
            if (c == '\\' && i < s.length()) {
                char e = s.charAt(i++);
                switch (e) {
                    case 'n': sb.append('\n'); break;
                    case 't': sb.append('\t'); break;
                    case 'r': sb.append('\r'); break;
                    case 'b': sb.append('\b'); break;
                    case 'f': sb.append('\f'); break;
                    case 'u':
                        if (i + 4 <= s.length()) {
                            sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                            i += 4;
                        }
                        break;
                    default: sb.append(e);
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private Object number() {
        int start = i;
        while (i < s.length() && "-+.eE0123456789".indexOf(s.charAt(i)) >= 0) i++;
        try {
            String t = s.substring(start, i);
            if (t.contains(".") || t.contains("e") || t.contains("E")) return Double.parseDouble(t);
            return Long.parseLong(t);
        } catch (Exception e) {
            return 0L;
        }
    }

    public static String write(Object v) {
        StringBuilder sb = new StringBuilder();
        write(sb, v);
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    private static void write(StringBuilder sb, Object v) {
        if (v == null) { sb.append("null"); return; }
        if (v instanceof String) { quote(sb, (String) v); return; }
        if (v instanceof Number || v instanceof Boolean) { sb.append(v); return; }
        if (v instanceof Map) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> e : ((Map<String, Object>) v).entrySet()) {
                if (!first) sb.append(',');
                first = false;
                quote(sb, e.getKey());
                sb.append(':');
                write(sb, e.getValue());
            }
            sb.append('}');
            return;
        }
        if (v instanceof Iterable) {
            sb.append('[');
            boolean first = true;
            for (Object o : (Iterable<Object>) v) {
                if (!first) sb.append(',');
                first = false;
                write(sb, o);
            }
            sb.append(']');
            return;
        }
        quote(sb, String.valueOf(v));
    }

    private static void quote(StringBuilder sb, String s) {
        sb.append('"');
        for (int k = 0; k < s.length(); k++) {
            char c = s.charAt(k);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        sb.append('"');
    }

    private Json() { this.s = ""; }

    public static Map<String, Object> map() { return new LinkedHashMap<>(); }

    }

}
