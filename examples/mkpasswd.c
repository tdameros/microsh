/**
 * \file            mkpasswd.c
 * \brief           Host-side tool to generate a salt/hash pair for microsh_credentials_t
 */

/*
 * Copyright (c) 2022 Dmitry KARASEV
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * This file is part of microSH - Shell for Embedded Systems library.
 *
 * Author:          Dmitry KARASEV <karasevsdmitry@yandex.ru>
 * Version:         2.0.0-dev
 */

/*
 * Run on a development machine to turn a password into a salt/hash pair, without ever
 * writing the plaintext password into the firmware source:
 *
 *     cc -o mkpasswd mkpasswd.c sha256.c && ./mkpasswd 'my-password'
 *
 * The printed .salt/.hash pair is meant to be pasted directly into a microsh_credentials_t
 * entry (see example.c) or flashed to the target's non-volatile storage. It uses the same
 * salted SHA-256 scheme as the example hash_password() so a device built with the example
 * hash function accepts it as-is; if you assign your own microsh_hash_fn instead, adapt the
 * hashing below to match it.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "sha256.h"

#define MKPASSWD_SALT_LEN                     16

static void print_hex_array(const uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        printf("0x%02X%s", data[i], i + 1 < len ? ", " : "");
    }
}

int main(int argc, char** argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <password>\n", argv[0]);
        return 1;
    }

    const char* password = argv[1];
    uint8_t salt[MKPASSWD_SALT_LEN];
    uint8_t hash[SHA256_HASH_SIZE];
    sha256_ctx_t ctx;

    srand((unsigned)time(NULL));
    for (size_t i = 0; i < sizeof(salt); ++i) {
        salt[i] = (uint8_t)rand();
    }

    sha256_init(&ctx);
    sha256_update(&ctx, salt, sizeof(salt));
    sha256_update(&ctx, (const uint8_t*)password, strlen(password));
    sha256_final(&ctx, hash);

    printf("Paste into a microsh_credentials_t entry:\n");
    printf(".salt = { ");
    print_hex_array(salt, sizeof(salt));
    printf(" },\n");
    printf(".hash = { ");
    print_hex_array(hash, sizeof(hash));
    printf(" }\n");

    /* Best-effort: scrub the password from this process' memory before exiting */
    memset((void*)password, 0, strlen(password));

    return 0;
}
