package com.example.rfc4998.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class MapController {

    @GetMapping("/map")
    public String mapPage() {
        return "map";  // sẽ trả về file map.html trong templates
    }
    @GetMapping("/map-fence")
    public String mapFence() {
        return "map-fence"; // lấy từ templates/map-fence.html
    }
    @GetMapping("/map-command")
    public String mapCommand() {
        return "map-command"; // lấy từ templates/map-command.html
    }
}
