package main

import (
	"net/http"
	"os/exec"
	"fmt"
)

var cache = map[string]string{}

func searchHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	rows, _ := db.Query(fmt.Sprintf("SELECT * FROM items WHERE name='%s'", q))
	defer rows.Close()
}

func pingHandler(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	out, _ := exec.Command("sh", "-c", "ping -c1 "+host).Output()
	w.Write(out)
}

func proxyHandler(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	resp, _ := http.Get(target)
	defer resp.Body.Close()
}

func main() {
	http.HandleFunc("/search", searchHandler)
	http.HandleFunc("/ping", pingHandler)
	http.HandleFunc("/proxy", proxyHandler)
	http.ListenAndServe(":8080", nil)
}
