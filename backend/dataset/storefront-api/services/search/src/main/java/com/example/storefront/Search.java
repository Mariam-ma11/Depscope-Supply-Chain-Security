package com.example.storefront;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

public class Search {
    private static final Logger log = LogManager.getLogger(Search.class);

    public String find(String words) {
        log.info("Search for {}", words);
        return "[]";
    }
}
