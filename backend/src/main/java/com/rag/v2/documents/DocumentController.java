package com.rag.v2.documents;

import java.util.List;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.http.MediaType;

import com.rag.v2.security.TenantContext;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/api/documents")
public class DocumentController {

    private final DocumentService documentService;

    public DocumentController(DocumentService documentService) {
        this.documentService = documentService;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public DocumentDtos.DocumentResponse create(
            @AuthenticationPrincipal TenantContext ctx,
            @Valid @RequestBody DocumentDtos.CreateDocumentRequest req
    ) {
        return documentService.createDocument(ctx, req);
    }

    @GetMapping
    public List<DocumentDtos.DocumentResponse> list(@AuthenticationPrincipal TenantContext ctx) {
        return documentService.listDocuments(ctx);
    }

    @GetMapping("/{id}")
    public DocumentDtos.DocumentResponse get(
            @AuthenticationPrincipal TenantContext ctx,
            @PathVariable UUID id
    ) {
        return documentService.getDocument(ctx, id);
    }

    @PostMapping("/{id}/revoke")
    public DocumentDtos.DocumentResponse revoke(
            @AuthenticationPrincipal TenantContext ctx,
            @PathVariable UUID id
    ) {
        return documentService.revokeDocument(ctx, id);
    }

    @PostMapping(value = "/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @ResponseStatus(HttpStatus.CREATED)
    public DocumentDtos.DocumentResponse upload(
            @AuthenticationPrincipal TenantContext ctx,
            @RequestParam("file") MultipartFile file,
            @RequestParam("title") String title,
            @RequestParam("dept") String dept,
            @RequestParam(value = "classification", defaultValue = "1") int classification,
            @RequestParam("allowedRoles") List<String> allowedRoles
    ) {
        return documentService.uploadDocument(ctx, file, title, dept, classification, allowedRoles);
    }
}