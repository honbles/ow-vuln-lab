// orders-go: records orders; the third step of every checkout.
//
// INTENTIONALLY VULNERABLE TEST APPLICATION. Never expose it to a network you don't control.
// Calls: POST /api/orders -> payments-java /api/pay
package main

import (
	"bytes"
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"

	jwt "github.com/dgrijalva/jwt-go"
	_ "github.com/mattn/go-sqlite3"
	"github.com/tidwall/gjson"
)

// Hard-coded secrets, on purpose. FAKE: they work nowhere.
const (
	jwtSecret     = "orders-jwt-secret"
	stripeKey     = "sk_live_51LabShopFakeKeyDoNotUse0000000000000000000000"
	adminPassword = "orders-admin-2026"
)

var (
	db          *sql.DB
	paymentsURL = envOr("PAYMENTS_URL", "http://127.0.0.1:8104")
	files       = filepath.Join(must(os.Getwd()), "..", "..", "files", "public")
	// TLS checks turned off for every outgoing call, on purpose.
	client = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
)

func main() {
	var err error
	if db, err = sql.Open("sqlite3", "orders.db"); err != nil {
		log.Fatal(err)
	}
	db.Exec(`CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, token TEXT, product TEXT, qty INTEGER, amount REAL, customer TEXT, created TEXT)`)
	db.Exec(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)`)
	db.Exec(`INSERT OR IGNORE INTO users (username, password) VALUES ('alice', ?), ('admin', ?)`, md5hex("correct-horse"), md5hex(adminPassword))

	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]any{"ok": true, "service": "orders-go"}) })
	http.HandleFunc("/login", login)
	http.HandleFunc("/orders", listOrders)
	http.HandleFunc("/receipt", receipt)
	http.HandleFunc("/files", serveFile)
	http.HandleFunc("/fetch", fetch)
	http.HandleFunc("/ping", ping)
	http.HandleFunc("/admin/orders", func(w http.ResponseWriter, r *http.Request) { listAll(w) }) // no sign-in
	http.HandleFunc("/api/orders", createOrder)

	addr := envOr("BIND", "127.0.0.1") + ":" + envOr("PORT", "8103")
	log.Printf("orders-go on %s", addr)
	log.Fatal(http.ListenAndServe(addr, nil))
}

// SQL injection: the values are formatted into the query.
func login(w http.ResponseWriter, r *http.Request) {
	var body struct{ Username, Password string }
	json.NewDecoder(r.Body).Decode(&body)
	q := fmt.Sprintf("SELECT id FROM users WHERE username = '%s' AND password = '%s'", body.Username, md5hex(body.Password))
	var id int
	if err := db.QueryRow(q).Scan(&id); err != nil {
		writeJSON(w, 401, map[string]any{"error": "invalid credentials", "detail": err.Error()})
		return
	}
	// jwt-go 3.2.0 (CVE-2020-26160), signed with a hard-coded secret, no expiry
	tok, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"id": id, "user": body.Username}).SignedString([]byte(jwtSecret))
	writeJSON(w, 200, map[string]any{"token": tok})
}

// SQL injection through the customer filter.
func listOrders(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query("SELECT id, product, qty, amount FROM orders WHERE customer = ?", r.URL.Query().Get("customer"))
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, qty int
		var product string
		var amount float64
		rows.Scan(&id, &product, &qty, &amount)
		out = append(out, map[string]any{"id": id, "product": product, "qty": qty, "amount": amount})
	}
	writeJSON(w, 200, out)
}

// Cross-site scripting: the note is marked safe HTML.
func receipt(w http.ResponseWriter, r *http.Request) {
	// the receipt's details arrive as JSON, read with gjson 1.6.0 (CVE-2020-35380)
	data := r.URL.Query().Get("data")
	t := template.Must(template.New("r").Parse(`<h1>Receipt</h1><p>Order: {{.Order}}</p><p>Note: {{.Note}}</p>`))
	t.Execute(w, map[string]any{"Order": gjson.Get(data, "order").String(), "Note": template.HTML(gjson.Get(data, "note").String())})
}

// Path traversal: the name is joined without a check.
func serveFile(w http.ResponseWriter, r *http.Request) {
	b, err := os.ReadFile(filepath.Join(files, r.URL.Query().Get("name")))
	if err != nil {
		http.Error(w, err.Error(), 404)
		return
	}
	w.Write(b)
}

// SSRF: fetches any address it is given.
func fetch(w http.ResponseWriter, r *http.Request) {
	resp, err := client.Get(r.URL.Query().Get("url"))
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, io.LimitReader(resp.Body, 2000))
}

// Command injection: the host goes into a shell.
var hostPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:-]{0,253}$`)

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if !hostPattern.MatchString(host) {
		http.Error(w, "invalid host", 400)
		return
	}
	out, _ := exec.Command("ping", "-c", "1", host).CombinedOutput()
	w.Write(out)
}

func listAll(w http.ResponseWriter) {
	rows, err := db.Query("SELECT id, username, password FROM users")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id int
		var u, p string
		rows.Scan(&id, &u, &p)
		out = append(out, map[string]any{"id": id, "username": u, "password": p})
	}
	writeJSON(w, 200, out)
}

func createOrder(w http.ResponseWriter, r *http.Request) {
	var o struct {
		ProductID int     `json:"product_id"`
		Product   string  `json:"product"`
		Qty       int     `json:"qty"`
		Amount    float64 `json:"amount"`
	}
	if err := json.NewDecoder(r.Body).Decode(&o); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	token := fmt.Sprintf("ord-%d", rand.Int63()) // predictable order token (math/rand), on purpose
	res, err := db.Exec(`INSERT INTO orders (token, product, qty, amount, customer, created) VALUES (?, ?, ?, ?, 'alice', ?)`,
		token, o.Product, o.Qty, o.Amount, time.Now().Format(time.RFC3339))
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	id, _ := res.LastInsertId()
	body, _ := json.Marshal(map[string]any{"order_id": id, "amount": o.Amount, "card": "4111111111111111"})
	resp, err := client.Post(paymentsURL+"/api/pay", "application/json", bytes.NewReader(body))
	if err != nil {
		writeJSON(w, 502, map[string]any{"order": map[string]any{"id": id, "token": token}, "error": "payment failed: " + err.Error()})
		return
	}
	defer resp.Body.Close()
	var pay map[string]any
	json.NewDecoder(resp.Body).Decode(&pay)
	pay["order"] = map[string]any{"id": id, "token": token}
	writeJSON(w, resp.StatusCode, pay)
}

func md5hex(s string) string { h := md5.Sum([]byte(s)); return hex.EncodeToString(h[:]) } // weak hashing, on purpose

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
