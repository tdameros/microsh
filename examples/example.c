/**
 * \file            example.c
 * \brief           Platform independent interface for implementing some
 *                  specific function for target system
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

#include <stdio.h>
#include <string.h>
#include "microsh.h"
#include "example_misc.h"
#if MICROSH_CFG_HASHED_PASSWORDS
#include "sha256.h"
#endif /* MICROSH_CFG_HASHED_PASSWORDS */

/* Create microsh instance */
static microsh_t sh;

#if MICROSH_CFG_CONSOLE_SESSIONS
#if MICROSH_CFG_HASHED_PASSWORDS
/*
 * Console sessions credentials for authorization process.
 *
 * No plaintext password ever appears in source code: each entry only stores a salt and
 * the salted SHA-256 digest of the real password (see hash_password() below). These pairs
 * are meant to be generated once, offline, e.g. with the mkpasswd.c host tool built from
 * sha256.c/.h, then copied here or flashed to the target's non-volatile storage. To add a
 * user, generate a new salt/hash pair the same way instead of writing a password here.
 * Existing users can change their own password at runtime with the library's built-in
 * 'passwd' command (MICROSH_CFG_PASSWD_CMD), see passwd_changed_callback() below
 */
static microsh_credentials_t credentials[2] = {
    {
        .login_type = _LOGIN_TYPE_DEBUG,
        .username = "debug",
        .salt = { 0x3F, 0xA1, 0x08, 0x77, 0xC2, 0x5E, 0x91, 0x0D, 0x4B, 0x66, 0x2A, 0xE7, 0x19, 0xF4, 0x83, 0x5C },
        .hash = { 0x9D, 0x05, 0xCC, 0xC6, 0x61, 0x80, 0x90, 0x47, 0x71, 0xC2, 0x9A, 0xB9, 0x85, 0x58, 0xF2, 0x9A,
                  0xB8, 0x58, 0xD1, 0xD8, 0x50, 0x64, 0x66, 0x9A, 0x1D, 0xD7, 0xC4, 0x1A, 0x44, 0xF6, 0x5A, 0xD1 }
    },
    {
        .login_type = _LOGIN_TYPE_ADMIN,
        .username = "admin",
        .salt = { 0xD6, 0x02, 0x9B, 0x4E, 0x71, 0xC8, 0x3D, 0xA5, 0x1F, 0x60, 0x94, 0x2C, 0xE3, 0x87, 0x0B, 0x5A },
        .hash = { 0x07, 0x2F, 0xC7, 0x55, 0x20, 0x5F, 0xA1, 0x54, 0xD2, 0x16, 0xD5, 0xEA, 0x35, 0x58, 0x37, 0x40,
                  0x3B, 0x09, 0xE0, 0x28, 0x04, 0x2F, 0x2C, 0x94, 0xDF, 0xBF, 0x1A, 0xDD, 0xD2, 0x43, 0x48, 0x6A }
    }
};

static microshr_t hash_password(const char* password, size_t password_len,
                                    const uint8_t* salt, size_t salt_len, uint8_t* out_hash);
#if MICROSH_CFG_PASSWD_CMD
static void passwd_changed_callback(microsh_t* msh, uint32_t login_type);
#endif /* MICROSH_CFG_PASSWD_CMD */
#else
/* Console sessions credentials for authorization process, compared as clear text. Only
   meant for quick prototyping, see MICROSH_CFG_HASHED_PASSWORDS to hash them instead */
static microsh_credentials_t credentials[2] = {
    { .login_type = _LOGIN_TYPE_DEBUG, .username = "debug", .password = "54321" },
    { .login_type = _LOGIN_TYPE_ADMIN, .username = "admin", .password = "12345" }
};
#endif /* MICROSH_CFG_HASHED_PASSWORDS */

static void log_in_callback(microsh_t* msh);
#endif /* MICROSH_CFG_CONSOLE_SESSIONS */

/**
 * \brief           Program entry point
 */
int main (void/*int argc, char** argv*/) {
    static microsh_t* psh = &sh;
    microshr_t cmd_reg_res = microshOK;

    /* Hardware initialization */
    init();

    /* Initialize library with microsh instance and print callback placed in microrl instance */
    microsh_init(psh, microrl_print);

#if MICROSH_CFG_CONSOLE_SESSIONS
#if MICROSH_CFG_HASHED_PASSWORDS
    /* Initialize sessions credentials (already holding salt/hash pairs, see above)
       and assign the password hash function used to verify logins */
    microsh_session_init(&sh, credentials, MICROSH_ARRAYSIZE(credentials), hash_password, log_in_callback);

#if MICROSH_CFG_PASSWD_CMD
    /* The library's built-in 'passwd' command only changes msh->session.credentials[] in RAM.
       Assign a callback to persist the new salt/hash pair, otherwise a password change is
       lost on the next reboot (see passwd_changed_callback() below) */
    microsh_session_set_passwd_changed_cb(&sh, passwd_changed_callback);
#endif /* MICROSH_CFG_PASSWD_CMD */
#else
    /* Initialize sessions credentials, compared as clear text (see credentials[] above) */
    microsh_session_init(&sh, credentials, MICROSH_ARRAYSIZE(credentials), log_in_callback);
#endif /* MICROSH_CFG_HASHED_PASSWORDS */

    /* Registering additional commands for the authorization process (optional) */
    cmd_reg_res = register_auth_commands(psh);
#else
    /* Registering shell commands */
    cmd_reg_res = register_all_commands(psh);
#endif /* MICROSH_CFG_CONSOLE_SESSIONS */

    if (cmd_reg_res != microshOK) {
        microrl_print(&psh->mrl, "No memory to register all commands!"MICRORL_CFG_END_LINE);
    }

#if MICRORL_CFG_USE_COMPLETE
    /* Set callback for auto-completion */
    microrl_set_complete_callback(&psh->mrl, complet);
#endif /* MICRORL_CFG_USE_COMPLETE */

#if MICRORL_CFG_USE_CTRL_C
    /* Set callback for Ctrl+C handling */
    microrl_set_sigint_callback(&psh->mrl, sigint);
#endif /* MICRORL_CFG_USE_CTRL_C */

    while (1) {
#if MICROSH_CFG_CONSOLE_SESSIONS
        if (sh.cmds[0].arg_num == 0) {
            if (!sh.session.status.flags.logged_in) {
                cmd_reg_res = register_auth_commands(psh);
            } else {
                cmd_reg_res = register_all_commands(psh);
            }

            if (cmd_reg_res != microshOK) {
                microrl_print(&psh->mrl, "No memory to register all commands!"MICRORL_CFG_END_LINE);
            }
        }
#endif /* MICROSH_CFG_CONSOLE_SESSIONS */

        /* Put received char from stdin to microrl instance */
        char ch = get_char();
        microrl_processing_input(&psh->mrl, &ch, 1);
    }

    return 0;
}

#if MICROSH_CFG_CONSOLE_SESSIONS
#if MICROSH_CFG_HASHED_PASSWORDS
#if MICROSH_CFG_HASH_LEN != SHA256_HASH_SIZE
#error "hash_password() below produces a SHA256_HASH_SIZE digest, set MICROSH_CFG_HASH_LEN to match"
#endif

/**
 * \brief           Example password hash function, salted SHA-256
 * \note            SHA-256 here comes from this repository's minimal example implementation
 *                      (see sha256.h), provided only to demonstrate wiring a real cryptographic
 *                      hash into \ref microsh_hash_fn. Prefer a vetted, hardened implementation
 *                      (mbedTLS, tinycrypt, a hardware crypto peripheral, ...) in a real product
 * \param[in]       password: Pointer to password characters to hash
 * \param[in]       password_len: Length of password in units of bytes
 * \param[in]       salt: Pointer to salt to mix with password before hashing
 * \param[in]       salt_len: Length of salt in units of bytes
 * \param[out]      out_hash: Output buffer to write computed hash to, MICROSH_CFG_HASH_LEN bytes long
 * \return          \ref microshOK on success
 */
static microshr_t hash_password(const char* password, size_t password_len,
                                    const uint8_t* salt, size_t salt_len, uint8_t* out_hash) {
    sha256_ctx_t ctx;

    sha256_init(&ctx);
    sha256_update(&ctx, salt, salt_len);
    sha256_update(&ctx, (const uint8_t*)password, password_len);
    sha256_final(&ctx, out_hash);

    return microshOK;
}

#if MICROSH_CFG_PASSWD_CMD
/**
 * \brief           Called after the built-in 'passwd' command changes a user's password
 * \note            msh->session.credentials[] already holds the new salt/hash pair in RAM at
 *                      this point (look it up by login_type, same as in the credentials[]
 *                      array above); persist it here (flash, EEPROM, ...) so it survives a
 *                      reboot. This example only prints a reminder, since there is no real
 *                      non-volatile storage to write to on a host build
 * \param[in]       msh: microSH instance
 * \param[in]       login_type: Login type of the user whose password was changed
 */
static void passwd_changed_callback(microsh_t* msh, uint32_t login_type) {
    MICROSH_UNUSED(msh);
    printf("TODO: persist the new salt/hash for login_type %u to non-volatile storage"MICRORL_CFG_END_LINE,
            (unsigned)login_type);
}
#endif /* MICROSH_CFG_PASSWD_CMD */
#endif /* MICROSH_CFG_HASHED_PASSWORDS */

/**
 * \brief           Post log in callback. Clears auth commands
 * \param[in]       msh: microSH instance
 */
static void log_in_callback(microsh_t* msh) {
    microsh_cmd_unregister_all(msh);
}
#endif /* MICROSH_CFG_CONSOLE_SESSIONS */
