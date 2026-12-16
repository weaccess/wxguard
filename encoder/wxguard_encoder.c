#include <dirent.h>
#include <fnmatch.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include "../common/wxguard_format.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

typedef struct wxg_stats_s {
    size_t dirs_seen;
    size_t files_seen;
    size_t php_files_encoded;
    size_t skipped_non_php;
    size_t errors;
    size_t skipped_symlinks;
    size_t skipped_excluded;
} wxg_stats_t;

static void write_be16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)((v >> 8) & 0xffu);
    p[1] = (unsigned char)(v & 0xffu);
}

static void write_be32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)((v >> 24) & 0xffu);
    p[1] = (unsigned char)((v >> 16) & 0xffu);
    p[2] = (unsigned char)((v >> 8) & 0xffu);
    p[3] = (unsigned char)(v & 0xffu);
}

static void write_be64(unsigned char *p, uint64_t v)
{
    p[0] = (unsigned char)((v >> 56) & 0xffu);
    p[1] = (unsigned char)((v >> 48) & 0xffu);
    p[2] = (unsigned char)((v >> 40) & 0xffu);
    p[3] = (unsigned char)((v >> 32) & 0xffu);
    p[4] = (unsigned char)((v >> 24) & 0xffu);
    p[5] = (unsigned char)((v >> 16) & 0xffu);
    p[6] = (unsigned char)((v >> 8) & 0xffu);
    p[7] = (unsigned char)(v & 0xffu);
}

static int read_entire_file(const char *path, unsigned char **out, size_t *out_len)
{
    FILE *fp = NULL;
    long len;
    unsigned char *buf = NULL;
    size_t nread;

    fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "cannot open %s: %s\n", path, strerror(errno));
        return 0;
    }

    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return 0;
    }

    len = ftell(fp);
    if (len < 0) {
        fclose(fp);
        return 0;
    }

    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return 0;
    }

    buf = (unsigned char *)malloc((size_t)len + 1u);
    if (!buf) {
        fclose(fp);
        return 0;
    }

    nread = fread(buf, 1, (size_t)len, fp);
    fclose(fp);

    if (nread != (size_t)len) {
        free(buf);
        return 0;
    }

    buf[nread] = '\0';
    *out = buf;
    *out_len = nread;
    return 1;
}

static int write_entire_file(const char *path, const unsigned char *buf, size_t len)
{
    FILE *fp = fopen(path, "wb");
    size_t nwritten;
    if (!fp) {
        fprintf(stderr, "cannot write %s: %s\n", path, strerror(errno));
        return 0;
    }

    nwritten = fwrite(buf, 1, len, fp);
    fclose(fp);
    return nwritten == len;
}

static void bin2hex(const unsigned char *src, size_t len, char *dst)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        dst[i * 2] = hex[(src[i] >> 4) & 0x0f];
        dst[i * 2 + 1] = hex[src[i] & 0x0f];
    }
    dst[len * 2] = '\0';
}

static int strip_php_opening_tag(const unsigned char *src, size_t src_len, unsigned char **out, size_t *out_len, uint16_t *out_flags)
{
    size_t pos = 0;
    unsigned char *buf;
    uint16_t flags = WXG_FLAG_SOURCE_IS_FULL_FILE;

    if (src_len >= 3 && src[0] == 0xef && src[1] == 0xbb && src[2] == 0xbf) {
        pos = 3;
    }

    if (src_len >= pos + 2 && src[pos] == '#' && src[pos + 1] == '!') {
        while (pos < src_len && src[pos] != '\n') {
            pos++;
        }
        if (pos < src_len) {
            pos++;
        }
    }

    if (src_len >= pos + 5 && memcmp(src + pos, "<?php", 5) == 0) {
        pos += 5;
        flags = WXG_FLAG_SOURCE_IS_PHP_BODY;
        if (pos < src_len && src[pos] == '\r') {
            pos++;
        }
        if (pos < src_len && src[pos] == '\n') {
            pos++;
        } else if (pos < src_len && src[pos] == ' ') {
            while (pos < src_len && (src[pos] == ' ' || src[pos] == '\t')) {
                pos++;
            }
            if (pos < src_len && src[pos] == '\r') {
                pos++;
            }
            if (pos < src_len && src[pos] == '\n') {
                pos++;
            }
        }
    } else if (src_len >= pos + 3 && memcmp(src + pos, "<?=", 3) == 0) {
        pos += 3;
        flags = WXG_FLAG_SOURCE_IS_PHP_BODY;
    }

    buf = (unsigned char *)malloc(src_len - pos + 1u);
    if (!buf) {
        return 0;
    }
    memcpy(buf, src + pos, src_len - pos);
    buf[src_len - pos] = '\0';
    *out = buf;
    *out_len = src_len - pos;
    if (out_flags) {
        *out_flags = flags;
    }
    return 1;
}

static int derive_content_key(const char *master_secret,
                              const unsigned char file_id[WXG_FILE_ID_LEN],
                              unsigned char out_key[WXG_AES_KEY_LEN])
{
    unsigned int out_len = 0;
    unsigned char data[WXG_FILE_ID_LEN + 16];
    const char *label = "wxguard-file-v2";

    memcpy(data, file_id, WXG_FILE_ID_LEN);
    memcpy(data + WXG_FILE_ID_LEN, label, strlen(label));

    if (!HMAC(EVP_sha256(),
              master_secret,
              (int)strlen(master_secret),
              data,
              WXG_FILE_ID_LEN + (int)strlen(label),
              out_key,
              &out_len)) {
        return 0;
    }

    return out_len == WXG_AES_KEY_LEN;
}

static int aes_gcm_encrypt(const unsigned char *plaintext,
                           size_t plaintext_len,
                           const unsigned char key[WXG_AES_KEY_LEN],
                           unsigned char nonce[WXG_NONCE_LEN],
                           unsigned char tag[WXG_TAG_LEN],
                           unsigned char **out_ciphertext,
                           size_t *out_ciphertext_len)
{
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char *ciphertext = NULL;
    int len = 0;
    int written = 0;
    int final_len = 0;
    int ok = 0;

    ciphertext = (unsigned char *)malloc(plaintext_len ? plaintext_len : 1u);
    if (!ciphertext) {
        goto cleanup;
    }

    if (RAND_bytes(nonce, WXG_NONCE_LEN) != 1) {
        goto cleanup;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        goto cleanup;
    }

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        goto cleanup;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, WXG_NONCE_LEN, NULL) != 1) {
        goto cleanup;
    }

    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) {
        goto cleanup;
    }

    if (plaintext_len > 0) {
        if (EVP_EncryptUpdate(ctx, ciphertext, &written, plaintext, (int)plaintext_len) != 1) {
            goto cleanup;
        }
    }

    if (EVP_EncryptFinal_ex(ctx, ciphertext + written, &final_len) != 1) {
        goto cleanup;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, WXG_TAG_LEN, tag) != 1) {
        goto cleanup;
    }

    len = written + final_len;
    *out_ciphertext = ciphertext;
    *out_ciphertext_len = (size_t)len;
    ciphertext = NULL;
    ok = 1;

cleanup:
    if (ctx) {
        EVP_CIPHER_CTX_free(ctx);
    }
    if (ciphertext) {
        free(ciphertext);
    }
    return ok;
}

static int base64_encode_alloc(const unsigned char *src, size_t src_len, char **out_b64, size_t *out_b64_len)
{
    size_t alloc_len = ((src_len + 2u) / 3u) * 4u + 1u;
    unsigned char *buf = (unsigned char *)malloc(alloc_len);
    int enc_len;

    if (!buf) {
        return 0;
    }

    enc_len = EVP_EncodeBlock(buf, src, (int)src_len);
    if (enc_len < 0) {
        free(buf);
        return 0;
    }

    buf[enc_len] = '\0';
    *out_b64 = (char *)buf;
    if (out_b64_len) {
        *out_b64_len = (size_t)enc_len;
    }
    return 1;
}

static int build_protected_blob(const unsigned char *payload,
                                size_t payload_len,
                                uint16_t flags,
                                const char *master_secret,
                                unsigned char file_id[WXG_FILE_ID_LEN],
                                unsigned char **out_blob,
                                size_t *out_blob_len)
{
    unsigned char *ciphertext = NULL;
    size_t ciphertext_len = 0;
    unsigned char key[WXG_AES_KEY_LEN];
    unsigned char nonce[WXG_NONCE_LEN];
    unsigned char tag[WXG_TAG_LEN];
    unsigned char *blob = NULL;
    size_t blob_len;
    uint64_t issued_at;

    if (RAND_bytes(file_id, WXG_FILE_ID_LEN) != 1) {
        return 0;
    }

    if (!derive_content_key(master_secret, file_id, key)) {
        return 0;
    }

    if (!aes_gcm_encrypt(payload, payload_len, key, nonce, tag, &ciphertext, &ciphertext_len)) {
        return 0;
    }

    issued_at = (uint64_t)time(NULL);
    blob_len = WXG_PROTECTED_HEADER_LEN + ciphertext_len;
    blob = (unsigned char *)calloc(1, blob_len);
    if (!blob) {
        free(ciphertext);
        return 0;
    }

    memcpy(blob, WXG_MAGIC, 4);
    write_be16(blob + 4, WXG_VERSION);
    write_be16(blob + 6, flags);
    write_be64(blob + 8, issued_at);
    memcpy(blob + 16, file_id, WXG_FILE_ID_LEN);
    write_be32(blob + 32, (uint32_t)ciphertext_len);
    memcpy(blob + 36, nonce, WXG_NONCE_LEN);
    memcpy(blob + 48, tag, WXG_TAG_LEN);
    memcpy(blob + WXG_PROTECTED_HEADER_LEN, ciphertext, ciphertext_len);

    free(ciphertext);
    *out_blob = blob;
    *out_blob_len = blob_len;
    return 1;
}

static int build_loader_stub(const char *payload_b64,
                             const char *file_id_hex,
                             char **out_stub,
                             size_t *out_stub_len)
{
    static const char *tpl =
        "<?php\n"
        "if (!function_exists('wxguard_load')) {\n"
        "    $__wx_ini = function_exists('php_ini_loaded_file') ? php_ini_loaded_file() : 'php.ini';\n"
        "    $__wx_msg_cli = \"\\nPHP script '\" . __FILE__ . \"' is protected by wxguard and requires the wxguard extension to be installed.\\n\\n\"\n"
        "        . \"1) Install or enable the wxguard loader on this PHP build.\\n\"\n"
        "        . \"2) Add extension=wxguard to \" . $__wx_ini . \" if needed.\\n\"\n"
        "        . \"3) Configure wxguard.master_key, wxguard.license_file and wxguard.public_key.\\n\\n\";\n"
        "    $__wx_msg_html = \"<html><body><strong>Protected PHP script</strong><br><br>PHP script '\" . htmlspecialchars(__FILE__, ENT_QUOTES, 'UTF-8') . \"' is protected by wxguard and requires the wxguard extension to be installed.<br><br>1) Install or enable the wxguard loader on this PHP build.<br>2) Add <code>extension=wxguard</code> to \" . htmlspecialchars($__wx_ini, ENT_QUOTES, 'UTF-8') . \" if needed.<br>3) Configure <code>wxguard.master_key</code>, <code>wxguard.license_file</code> and <code>wxguard.public_key</code>.</body></html>\";\n"
        "    die(PHP_SAPI === 'cli' ? $__wx_msg_cli : $__wx_msg_html);\n"
        "}\n"
        "return wxguard_load('%s', __FILE__);\n"
        "/* WXGUARD_FILE_ID:%s */\n";
    int needed = snprintf(NULL, 0, tpl, payload_b64, file_id_hex);
    char *stub;

    if (needed <= 0) {
        return 0;
    }

    stub = (char *)malloc((size_t)needed + 1u);
    if (!stub) {
        return 0;
    }

    snprintf(stub, (size_t)needed + 1u, tpl, payload_b64, file_id_hex);
    *out_stub = stub;
    if (out_stub_len) {
        *out_stub_len = (size_t)needed;
    }
    return 1;
}

static int has_php_extension(const char *path)
{
    const char *dot = strrchr(path, '.');
    return dot != NULL && strcmp(dot, ".php") == 0;
}

static int join_path(char *dst, size_t dst_size, const char *a, const char *b)
{
    int n;
    if (!a || !*a) {
        n = snprintf(dst, dst_size, "%s", b ? b : "");
    } else if (!b || !*b) {
        n = snprintf(dst, dst_size, "%s", a);
    } else {
        n = snprintf(dst, dst_size, "%s/%s", a, b);
    }
    return n > 0 && (size_t)n < dst_size;
}

static int relative_child_path(char *dst, size_t dst_size, const char *base_rel, const char *name)
{
    if (!base_rel || base_rel[0] == '\0') {
        return snprintf(dst, dst_size, "%s", name) > 0 && strlen(name) < dst_size;
    }
    return join_path(dst, dst_size, base_rel, name);
}

static int build_output_php_path(const char *output_root, const char *relative_input_path, char *dst, size_t dst_size)
{
    int n;

    if (!has_php_extension(relative_input_path)) {
        return 0;
    }

    n = snprintf(dst, dst_size, "%s/%s", output_root, relative_input_path);
    return n > 0 && (size_t)n < dst_size;
}

static int ensure_dir_recursive(const char *path)
{
    char tmp[PATH_MAX];
    size_t len;
    size_t i;

    if (!path || !*path) {
        return 0;
    }

    len = strlen(path);
    if (len >= sizeof(tmp)) {
        return 0;
    }

    memcpy(tmp, path, len + 1);

    if (tmp[len - 1] == '/' && len > 1) {
        tmp[len - 1] = '\0';
    }

    for (i = 1; tmp[i] != '\0'; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return 0;
            }
            tmp[i] = '/';
        }
    }

    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return 0;
    }

    return 1;
}

static int ensure_parent_dir(const char *path)
{
    char tmp[PATH_MAX];
    char *slash;

    if (strlen(path) >= sizeof(tmp)) {
        return 0;
    }

    strcpy(tmp, path);
    slash = strrchr(tmp, '/');
    if (!slash) {
        return 1;
    }

    if (slash == tmp) {
        return 1;
    }

    *slash = '\0';
    return ensure_dir_recursive(tmp);
}

static int encode_php_file(const char *input_path,
                           const char *output_path,
                           const char *relative_input_path,
                           const char *master_secret,
                           FILE *manifest_fp,
                           wxg_stats_t *stats)
{
    unsigned char *input = NULL;
    size_t input_len = 0;
    unsigned char *payload = NULL;
    size_t payload_len = 0;
    unsigned char *blob = NULL;
    size_t blob_len = 0;
    char *blob_b64 = NULL;
    size_t blob_b64_len = 0;
    char *stub = NULL;
    size_t stub_len = 0;
    unsigned char file_id[WXG_FILE_ID_LEN];
    char file_id_hex[(WXG_FILE_ID_LEN * 2) + 1];
    uint16_t payload_flags = 0;
    int ok = 0;

    if (!read_entire_file(input_path, &input, &input_len)) {
        fprintf(stderr, "failed to read source file: %s\n", input_path);
        goto cleanup;
    }

    if (!strip_php_opening_tag(input, input_len, &payload, &payload_len, &payload_flags)) {
        fprintf(stderr, "failed to normalize PHP payload: %s\n", input_path);
        goto cleanup;
    }

    if (!build_protected_blob(payload, payload_len, payload_flags, master_secret, file_id, &blob, &blob_len)) {
        fprintf(stderr, "failed to build protected blob for %s\n", input_path);
        goto cleanup;
    }

    if (!base64_encode_alloc(blob, blob_len, &blob_b64, &blob_b64_len)) {
        fprintf(stderr, "base64 encoding failed for %s\n", input_path);
        goto cleanup;
    }

    bin2hex(file_id, WXG_FILE_ID_LEN, file_id_hex);

    if (!build_loader_stub(blob_b64, file_id_hex, &stub, &stub_len)) {
        fprintf(stderr, "failed to build loader stub for %s\n", input_path);
        goto cleanup;
    }

    if (!ensure_parent_dir(output_path)) {
        fprintf(stderr, "failed to create parent directory for %s\n", output_path);
        goto cleanup;
    }

    if (!write_entire_file(output_path, (const unsigned char *)stub, stub_len)) {
        fprintf(stderr, "failed to write output file: %s\n", output_path);
        goto cleanup;
    }

    fprintf(stdout, "encoded: %s -> %s\n", input_path, output_path);
    fprintf(stdout, "file_id: %s\n", file_id_hex);
    fprintf(stdout, "embedded_blob_bytes: %zu\n", blob_len);
    fprintf(stdout, "embedded_blob_base64_chars: %zu\n", blob_b64_len);

    if (manifest_fp) {
        fprintf(manifest_fp, "%s|%s|%s\n", relative_input_path, output_path, file_id_hex);
        fflush(manifest_fp);
    }

    stats->php_files_encoded++;
    ok = 1;

cleanup:
    free(input);
    free(payload);
    free(blob);
    free(blob_b64);
    free(stub);

    if (!ok) {
        stats->errors++;
    }

    return ok;
}

static char *patterns[1024];
static size_t pattern_count;

static int add_pattern(const char *p)
{
    size_t n = strlen(p);
    while (n && p[n-1] == '/') n--;
    if (!n || pattern_count == 1024) return 0;
    patterns[pattern_count] = strndup(p, n);
    if (!patterns[pattern_count]) return 0;
    pattern_count++;
    return 1;
}

static int excluded(const char *rel, const char *name)
{
    size_t i;
    for (i = 0; i < pattern_count; i++) {
        const char *p = patterns[i];
        if (fnmatch(p, strchr(p, '/') ? rel : name, FNM_PATHNAME) == 0) return 1;
    }
    return 0;
}

static int load_ignore(const char *root)
{
    char path[PATH_MAX], *line = NULL;
    size_t cap = 0;
    ssize_t n;
    FILE *fp;
    if (!join_path(path, sizeof(path), root, ".wxguardignore")) return 0;
    fp = fopen(path, "r");
    if (!fp) return errno == ENOENT;
    while ((n = getline(&line, &cap, fp)) >= 0) {
        while (n && (line[n-1] == '\n' || line[n-1] == '\r')) line[--n] = 0;
        if (n && line[0] != '#' && !add_pattern(line)) { free(line); fclose(fp); return 0; }
    }
    free(line);
    int ok = !ferror(fp);
    fclose(fp);
    return ok;
}

static int process_project_dir(const char *current_input_dir,
                               const char *output_root,
                               const char *relative_dir,
                               const char *master_secret,
                               FILE *manifest_fp,
                               wxg_stats_t *stats)
{
    DIR *dir = NULL;
    struct dirent *entry;
    int ok = 1;

    dir = opendir(current_input_dir);
    if (!dir) {
        fprintf(stderr, "cannot open directory %s: %s\n", current_input_dir, strerror(errno));
        stats->errors++;
        return 0;
    }

    stats->dirs_seen++;

    while ((entry = readdir(dir)) != NULL) {
        char child_input[PATH_MAX];
        char child_rel[PATH_MAX];
        struct stat st;

        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        if (!join_path(child_input, sizeof(child_input), current_input_dir, entry->d_name)) {
            fprintf(stderr, "path too long under %s\n", current_input_dir);
            stats->errors++;
            ok = 0;
            continue;
        }

        if (!relative_child_path(child_rel, sizeof(child_rel), relative_dir, entry->d_name)) {
            fprintf(stderr, "relative path too long under %s\n", current_input_dir);
            stats->errors++;
            ok = 0;
            continue;
        }

        if (excluded(child_rel, entry->d_name)) {
            stats->skipped_excluded++;
            continue;
        }
        if (lstat(child_input, &st) != 0) {
            fprintf(stderr, "lstat failed for %s: %s\n", child_input, strerror(errno));
            stats->errors++;
            ok = 0;
            continue;
        }

        if (S_ISLNK(st.st_mode)) {
            fprintf(stdout, "symlink skipped: %s\n", child_input);
            stats->skipped_symlinks++;
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            char out_dir[PATH_MAX];
            if (!join_path(out_dir, sizeof(out_dir), output_root, child_rel)) {
                fprintf(stderr, "output directory path too long: %s\n", child_rel);
                stats->errors++;
                ok = 0;
                continue;
            }
            if (!ensure_dir_recursive(out_dir)) {
                fprintf(stderr, "failed to create output directory %s: %s\n", out_dir, strerror(errno));
                stats->errors++;
                ok = 0;
                continue;
            }
            if (!process_project_dir(child_input, output_root, child_rel, master_secret, manifest_fp, stats)) {
                ok = 0;
            }
            continue;
        }

        if (!S_ISREG(st.st_mode)) {
            continue;
        }

        stats->files_seen++;

        if (!has_php_extension(entry->d_name)) {
            stats->skipped_non_php++;
            continue;
        }

        {
            char output_file[PATH_MAX];
            if (!build_output_php_path(output_root, child_rel, output_file, sizeof(output_file))) {
                fprintf(stderr, "failed to build output path for %s\n", child_rel);
                stats->errors++;
                ok = 0;
                continue;
            }
            if (!encode_php_file(child_input, output_file, child_rel, master_secret, manifest_fp, stats)) {
                ok = 0;
            }
        }
    }

    closedir(dir);
    return ok;
}

static void usage(const char *argv0)
{
    fprintf(stderr,
            "Usage:\n"
            "  %s <input.php> <output.php> <master-secret>\n"
            "  %s <input-project-dir> <output-project-dir> <master-secret> [--exclude=PATTERN ...]\n\n"
            "Single-file mode encodes one .php file into one protected .php stub.\n"
            "Project mode walks directories recursively, preserves the tree in the output directory,\n"
            "and encodes only files ending with .php into protected .php stubs.\n",
            argv0,
            argv0);
}

int main(int argc, char **argv)
{
    struct stat st;

    if (argc < 4) {
        usage(argv[0]);
        return 1;
    }

    for (int i = 4; i < argc; i++) {
        if (strncmp(argv[i], "--exclude=", 10) != 0 || !add_pattern(argv[i]+10)) {
            usage(argv[0]); return 1;
        }
    }
    if (lstat(argv[1], &st) != 0) {
        fprintf(stderr, "cannot access %s: %s\n", argv[1], strerror(errno));
        return 1;
    }

    if (S_ISDIR(st.st_mode)) {
        char manifest_path[PATH_MAX];
        FILE *manifest_fp = NULL;
        wxg_stats_t stats;
        int ok;

        memset(&stats, 0, sizeof(stats));
        if (!load_ignore(argv[1])) { fprintf(stderr, "cannot read .wxguardignore\n"); return 1; }

        if (!ensure_dir_recursive(argv[2])) {
            fprintf(stderr, "failed to create output root %s: %s\n", argv[2], strerror(errno));
            return 1;
        }

        if (!join_path(manifest_path, sizeof(manifest_path), argv[2], "wxguard_manifest.txt")) {
            fprintf(stderr, "manifest path too long\n");
            return 1;
        }

        manifest_fp = fopen(manifest_path, "wb");
        if (!manifest_fp) {
            fprintf(stderr, "cannot write manifest %s: %s\n", manifest_path, strerror(errno));
            return 1;
        }

        fprintf(manifest_fp, "# relative_input_path|output_path|file_id_hex\n");
        ok = process_project_dir(argv[1], argv[2], "", argv[3], manifest_fp, &stats);
        fclose(manifest_fp);

        fprintf(stdout, "\nproject summary\n");
        fprintf(stdout, "input_root: %s\n", argv[1]);
        fprintf(stdout, "output_root: %s\n", argv[2]);
        fprintf(stdout, "directories_scanned: %zu\n", stats.dirs_seen);
        fprintf(stdout, "files_scanned: %zu\n", stats.files_seen);
        fprintf(stdout, "php_files_encoded: %zu\n", stats.php_files_encoded);
        fprintf(stdout, "non_php_skipped: %zu\n", stats.skipped_non_php);
        fprintf(stdout, "symlinks_skipped: %zu\n", stats.skipped_symlinks);
        fprintf(stdout, "excluded_skipped: %zu\n", stats.skipped_excluded);
        fprintf(stdout, "errors: %zu\n", stats.errors);
        fprintf(stdout, "manifest: %s\n", manifest_path);

        return (ok && stats.errors == 0) ? 0 : 1;
    }

    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "input must be a regular file or a directory\n");
        return 1;
    }

    if (!has_php_extension(argv[1])) {
        fprintf(stderr, "single-file mode only accepts input files ending with .php\n");
        return 1;
    }

    {
        wxg_stats_t stats;
        memset(&stats, 0, sizeof(stats));
        return encode_php_file(argv[1], argv[2], argv[1], argv[3], NULL, &stats) ? 0 : 1;
    }
}
