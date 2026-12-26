package lab.payments;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.apache.commons.text.StringSubstitutor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
import org.w3c.dom.Document;

/**
 * payments-java: card payments; the fourth step of every checkout.
 * INTENTIONALLY VULNERABLE TEST APPLICATION. Never expose it to a network you don't control.
 * Calls: POST /api/pay -> accounts-dotnet /api/notify
 */
@SpringBootApplication
@RestController
public class PaymentsApp {
    // Hard-coded key for card numbers, DES in ECB mode: weak on purpose. FAKE.
    private static final String CARD_KEY = "LabKey01";
    private static final Path FILES = Paths.get(System.getProperty("user.dir"), "..", "..", "files", "public");
    // Allow-list for /restore: only plain value types may be deserialized; everything else is rejected.
    private static final ObjectInputFilter RESTORE_FILTER = ObjectInputFilter.Config.createFilter(
            "maxdepth=10;maxrefs=1000;maxarray=10000;maxbytes=65536;"
            + "java.lang.String;java.lang.Number;java.lang.Integer;java.lang.Long;java.lang.Double;"
            + "java.lang.Float;java.lang.Short;java.lang.Byte;java.lang.Boolean;java.math.BigDecimal;java.math.BigInteger;"
            + "java.util.HashMap;java.util.ArrayList;!*");

    private final JdbcTemplate jdbc;
    private final RestTemplate http = new RestTemplate();

    @Value("${ACCOUNTS_URL:http://127.0.0.1:8105}")
    private String accountsURL;

    public PaymentsApp(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
        jdbc.execute("CREATE TABLE IF NOT EXISTS payments (id INTEGER PRIMARY KEY, order_id INTEGER, amount REAL, card TEXT, status TEXT)");
        jdbc.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)");
        jdbc.update("INSERT OR IGNORE INTO users (username, password) VALUES ('alice', ?), ('admin', ?)", md5("correct-horse"), md5("admin123"));
    }

    public static void main(String[] args) {
        System.setProperty("server.address", System.getenv().getOrDefault("BIND", "127.0.0.1"));
        System.setProperty("server.port", System.getenv().getOrDefault("PORT", "8104"));
        SpringApplication.run(PaymentsApp.class, args);
    }

    @GetMapping("/health")
    public Map<String, Object> health() { return Map.of("ok", true, "service", "payments-java"); }

    /** SQL injection: the values are concatenated into the query. */
    @PostMapping("/login")
    public ResponseEntity<Map<String, Object>> login(@RequestBody Map<String, String> body) {
        String sql = "SELECT id, username FROM users WHERE username = '" + body.getOrDefault("username", "")
                + "' AND password = '" + md5(body.getOrDefault("password", "")) + "'";
        List<Map<String, Object>> rows = jdbc.queryForList(sql);
        if (rows.isEmpty()) return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "invalid credentials"));
        return ResponseEntity.ok(Map.of("user", rows.get(0)));
    }

    /** SQL injection through the status filter. */
    @GetMapping("/payments")
    public List<Map<String, Object>> payments(@RequestParam(defaultValue = "paid") String status) {
        return jdbc.queryForList("SELECT id, order_id, amount, status FROM payments WHERE status = '" + status + "'");
    }

    /** XML external entities: invoices are parsed with the defaults. */
    @PostMapping(value = "/invoice", consumes = "application/xml")
    public Map<String, Object> invoice(@RequestBody String xml) throws Exception {
        DocumentBuilder b = DocumentBuilderFactory.newInstance().newDocumentBuilder();
        Document d = b.parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        return Map.of("customer", d.getDocumentElement().getTextContent());
    }

    /** Insecure deserialisation: a saved payment arrives as a serialised Java object. */
    @PostMapping("/restore")
    public Map<String, Object> restore(@RequestBody String b64) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64.trim())))) {
            in.setObjectInputFilter(RESTORE_FILTER);
            return Map.of("restored", String.valueOf(in.readObject()));
        }
    }

    /** Text4Shell: the greeting is interpolated with commons-text 1.9. */
    @GetMapping("/greeting")
    public Map<String, Object> greeting(@RequestParam(defaultValue = "customer") String name) {
        return Map.of("text", StringSubstitutor.createInterpolator().replace("Thank you, " + name));
    }

    /** Path traversal: the name is joined without a check. */
    @GetMapping("/files")
    public ResponseEntity<byte[]> files(@RequestParam(defaultValue = "welcome.txt") String name) throws Exception {
        return ResponseEntity.ok(Files.readAllBytes(FILES.resolve(name)));
    }

    /** SSRF: fetches any address it is given. */
    @GetMapping("/fetch")
    public String fetch(@RequestParam String url) throws Exception {
        try (InputStream in = new URL(url).openStream()) {
            return new String(in.readNBytes(2000), StandardCharsets.UTF_8);
        }
    }

    /** Command injection: the host goes into a shell. */
    @GetMapping("/ping")
    public String ping(@RequestParam(defaultValue = "127.0.0.1") String host) throws Exception {
        Process p = new ProcessBuilder("sh", "-c", "ping -c 1 " + host).redirectErrorStream(true).start();
        return new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }

    /** Broken access control: every payment with its card number, no sign-in. */
    @GetMapping("/admin/payments")
    public List<Map<String, Object>> all() { return jdbc.queryForList("SELECT * FROM payments"); }

    @PostMapping("/api/pay")
    public ResponseEntity<Map<String, Object>> pay(@RequestBody Map<String, Object> body) throws Exception {
        Object orderId = body.get("order_id");
        double amount = ((Number) body.getOrDefault("amount", 0)).doubleValue();
        String card = encrypt(String.valueOf(body.getOrDefault("card", "")));
        jdbc.update("INSERT INTO payments (order_id, amount, card, status) VALUES (?, ?, ?, 'paid')", orderId, amount, card);
        Map<String, Object> out = new HashMap<>();
        out.put("payment", Map.of("order_id", orderId, "amount", amount, "status", "paid"));
        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> notify = http.postForObject(accountsURL + "/api/notify",
                    Map.of("order_id", orderId, "amount", amount, "customer", "alice"), Map.class);
            if (notify != null) out.putAll(notify);
        } catch (Exception e) {
            out.put("notify_error", e.getMessage());
        }
        return ResponseEntity.ok(out);
    }

    private static String encrypt(String s) throws Exception {
        Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(CARD_KEY.getBytes(StandardCharsets.UTF_8), "DES"));
        return Base64.getEncoder().encodeToString(c.doFinal(s.getBytes(StandardCharsets.UTF_8)));
    }

    private static String md5(String s) {
        try {
            byte[] h = MessageDigest.getInstance("MD5").digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder b = new StringBuilder();
            for (byte x : h) b.append(String.format("%02x", x));
            return b.toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
