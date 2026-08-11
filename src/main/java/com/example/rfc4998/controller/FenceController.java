package com.example.rfc4998.controller;

import com.example.rfc4998.model.Fence;
import com.example.rfc4998.service.FenceService;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Collection;

@RestController
@RequestMapping("/api/fence")
public class FenceController {
    private final FenceService fenceService;
    public FenceController(FenceService s){ this.fenceService = s; }

    @GetMapping
    public Collection<Fence> list(){ return fenceService.list(); }

    @PostMapping
    public Fence create(@RequestBody Fence f){ return fenceService.save(f); }

    @GetMapping("/{id}")
    public Fence get(@PathVariable String id){ return fenceService.get(id); }
    
        
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable String id) {
        Fence removed = fenceService.delete(id);
        if (removed != null) {
            return ResponseEntity.noContent().build();
        } else {
            return ResponseEntity.notFound().build();
        }
    }
}
