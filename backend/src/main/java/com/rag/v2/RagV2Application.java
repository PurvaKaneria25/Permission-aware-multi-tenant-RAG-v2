package com.rag.v2;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class RagV2Application {
    public static void main(String[] args) {
        SpringApplication.run(RagV2Application.class, args);
    }
}