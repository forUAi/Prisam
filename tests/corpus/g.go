package main
import ("database/sql"; "fmt"; "net/http")
func g1(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	db.Query("SELECT * FROM t WHERE n = $1", q)          // SAFE
}
func g2(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	db.Query(fmt.Sprintf("SELECT * FROM t WHERE n='%s'", q))  // VULN
}
