package main

import ("database/sql"; "fmt"; "net/http"; "os/exec")

func getUser(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rows, _ := db.Query("SELECT * FROM users WHERE id = " + id)
	fmt.Fprintf(w, "%v", rows)
}

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
	w.Write(out)
}

func safeUser(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rows, _ := db.Query("SELECT * FROM users WHERE id = $1 AND tenant_id = $2", id, tenantOf(r))
	fmt.Fprintf(w, "%v", rows)
}

func main() {
	http.HandleFunc("/user", getUser)
	http.HandleFunc("/ping", ping)
}
