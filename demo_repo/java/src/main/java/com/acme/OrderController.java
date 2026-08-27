package com.acme;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.jdbc.core.JdbcTemplate;

@RestController
public class OrderController {
    private JdbcTemplate jdbcTemplate;
    private static SimpleDateFormat FORMAT = new SimpleDateFormat("yyyy-MM-dd");

    @PreAuthorize("hasRole('USER')")
    @GetMapping("/orders/{id}")
    public Order getOrder(@PathVariable String id) {
        return jdbcTemplate.queryForObject("SELECT * FROM orders WHERE id = " + id, Order.class);
    }

    @PreAuthorize("hasRole('USER')")
    @GetMapping("/orders/{id}/items")
    public List<Item> items(@PathVariable String id) {
        return jdbcTemplate.query("SELECT * FROM items WHERE order_id = ?", id);
    }

    @GetMapping("/orders/{id}/invoice")
    public Invoice invoice(@PathVariable String id) {
        return jdbcTemplate.queryForObject("SELECT * FROM invoice WHERE id = ?", id);
    }

    @PreAuthorize("hasRole('USER')")
    @PostMapping("/orders")
    public Order create(@RequestBody Order o) {
        try { return repo.save(o); } catch (Exception e) { return null; }
    }

    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/orders/{id}")
    public void delete(@PathVariable String id) { repo.deleteById(id); }
}
