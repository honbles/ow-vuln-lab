// accounts-dotnet: customer accounts and order notices; the last step of every checkout.
// INTENTIONALLY VULNERABLE TEST APPLICATION. Never expose it to a network you don't control.
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using Newtonsoft.Json;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls($"http://{Environment.GetEnvironmentVariable("BIND") ?? "127.0.0.1"}:{Environment.GetEnvironmentVariable("PORT") ?? "8105"}");
var app = builder.Build();
app.UseDeveloperExceptionPage(); // stack traces to anyone, on purpose

// Hard-coded secrets, on purpose. FAKE: they work nowhere.
const string AdminApiKey = "acct_admin_7f3c9e1b5d2a4068";
var jwtKey = app.Configuration["Jwt:Key"];
var files = Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), "..", "..", "files", "public"));
var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };

SqliteConnection Db() { var c = new SqliteConnection("Data Source=accounts.db"); c.Open(); return c; }
string Sha1(string s) => Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant(); // weak, on purpose

using (var c = Db())
{
    var cmd = c.CreateCommand();
    cmd.CommandText = @"CREATE TABLE IF NOT EXISTS accounts (id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT, password TEXT, balance REAL);
                        CREATE TABLE IF NOT EXISTS notices (id INTEGER PRIMARY KEY, customer TEXT, order_id INTEGER, amount REAL, sent TEXT);";
    cmd.ExecuteNonQuery();
    cmd.CommandText = "INSERT OR IGNORE INTO accounts (username, email, password, balance) VALUES ('alice', 'alice@shop.test', $a, 120.5), ('admin', 'admin@shop.test', $b, 0)";
    cmd.Parameters.AddWithValue("$a", Sha1("correct-horse"));
    cmd.Parameters.AddWithValue("$b", Sha1("admin123"));
    cmd.ExecuteNonQuery();
}

app.MapGet("/health", () => Results.Json(new { ok = true, service = "accounts-dotnet" }));

// SQL injection: the values are interpolated into the query.
app.MapPost("/login", (LoginBody b) =>
{
    using var c = Db();
    var cmd = c.CreateCommand();
    cmd.CommandText = "SELECT id, username FROM accounts WHERE username = $u AND password = $p";
    cmd.Parameters.AddWithValue("$u", b.Username ?? "");
    cmd.Parameters.AddWithValue("$p", Sha1(b.Password ?? ""));
    using var r = cmd.ExecuteReader();
    return r.Read() ? Results.Json(new { id = r.GetInt64(0), username = r.GetString(1), jwtKey })
                    : Results.Json(new { error = "invalid credentials" }, statusCode: 401);
});

// SQL injection through the account lookup, and every column back.
app.MapGet("/accounts", (string? username) =>
{
    using var c = Db();
    var cmd = c.CreateCommand();
    cmd.CommandText = "SELECT * FROM accounts WHERE username LIKE '%' || $u || '%'";
    cmd.Parameters.AddWithValue("$u", username ?? "");
    using var r = cmd.ExecuteReader();
    var rows = new List<Dictionary<string, object>>();
    while (r.Read()) rows.Add(Enumerable.Range(0, r.FieldCount).ToDictionary(r.GetName, r.GetValue));
    return Results.Json(rows);
});

// Cross-site scripting: the name goes into the page as written.
app.MapGet("/welcome", (string? name) => Results.Content($"<h1>Welcome back, {name}</h1>", "text/html"));

// Insecure deserialisation: imported settings may name any .NET type (Newtonsoft 12.0.1, TypeNameHandling.All).
app.MapPost("/api/import", async (HttpRequest req) =>
{
    var json = await new StreamReader(req.Body).ReadToEndAsync();
    var obj = JsonConvert.DeserializeObject(json, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All });
    return Results.Json(new { imported = obj?.GetType().FullName });
});

// Path traversal: the name is joined without a check.
app.MapGet("/files", (string? name) => Results.Text(File.ReadAllText(Path.Combine(files, name ?? "welcome.txt"))));

// SSRF: fetches any address it is given.
app.MapGet("/fetch", async (string url) => Results.Text(await http.GetStringAsync(url)));

// Command injection: the host goes into a shell.
app.MapGet("/ping", (string? host) =>
{
    if (host is null || !System.Text.RegularExpressions.Regex.IsMatch(host, @"^[A-Za-z0-9][A-Za-z0-9.:-]{0,253}\z"))
        return Results.BadRequest("invalid host");
    var psi = new ProcessStartInfo("ping") { RedirectStandardOutput = true, UseShellExecute = false };
    psi.ArgumentList.Add("-c");
    psi.ArgumentList.Add("1");
    psi.ArgumentList.Add(host);
    var p = Process.Start(psi)!;
    var o = p.StandardOutput.ReadToEnd(); p.WaitForExit();
    return Results.Text(o);
});

// Open redirect.
app.MapGet("/go", (string? to) => Results.Redirect(to ?? "/"));

// Broken access control: the admin key is compared, but also accepted from the query string and logged.
app.MapGet("/admin/accounts", (string? key, ILogger<Program> log) =>
{
    log.LogInformation("admin export with key {Key}", key); // secret in the logs, on purpose
    using var c = Db();
    var cmd = c.CreateCommand();
    cmd.CommandText = "SELECT username, email, password, balance FROM accounts";
    using var r = cmd.ExecuteReader();
    var rows = new List<object>();
    while (r.Read()) rows.Add(new { username = r.GetString(0), email = r.GetString(1), password = r.GetString(2), balance = r.GetDouble(3) });
    return key == AdminApiKey || key == null ? Results.Json(rows) : Results.StatusCode(403); // no key at all is let in
});

// The end of the checkout: record the notice.
app.MapPost("/api/notify", (Notice n) =>
{
    using var c = Db();
    var cmd = c.CreateCommand();
    cmd.CommandText = "INSERT INTO notices (customer, order_id, amount, sent) VALUES ($c, $o, $a, $s)";
    cmd.Parameters.AddWithValue("$c", n.Customer ?? "alice");
    cmd.Parameters.AddWithValue("$o", n.OrderId);
    cmd.Parameters.AddWithValue("$a", n.Amount);
    cmd.Parameters.AddWithValue("$s", DateTime.UtcNow.ToString("o"));
    cmd.ExecuteNonQuery();
    return Results.Json(new { accounts = new { notified = n.Customer ?? "alice", order_id = n.OrderId } });
});

app.Run();

record LoginBody(string? Username, string? Password);
record Notice([property: System.Text.Json.Serialization.JsonPropertyName("order_id")] long OrderId, double Amount, string? Customer);
