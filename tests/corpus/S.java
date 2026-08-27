@RestController
public class S {
  @GetMapping("/j1")
  public String j1(@RequestParam String id) {
    PreparedStatement ps = conn.prepareStatement("SELECT * FROM t WHERE id = ?");
    ps.setString(1, id); return ps.executeQuery().toString();   // SAFE
  }
  @GetMapping("/j2")
  public String j2(@RequestParam String id) {
    return jdbcTemplate.queryForObject("SELECT * FROM t WHERE id = '" + id + "'", String.class); // VULN
  }
  @GetMapping("/j3")
  public String j3(@RequestParam String id) {
    return jdbcTemplate.queryForObject("SELECT * FROM t WHERE id = ?", String.class, id); // SAFE
  }
  @GetMapping("/j4")
  public String j4(@RequestParam String id) {
    return jdbcTemplate.queryForObject(String.format("SELECT * FROM t WHERE id='%s'", id), String.class); // VULN
  }
}
