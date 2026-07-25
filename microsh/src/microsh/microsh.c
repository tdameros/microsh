/**
 * \file            microsh.c
 * \brief           microSH library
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
 * This file contains some code from LwSHELL - Lightweight shell library
 * by Tilen MAJERLE.
 *
 * Copyright (c) 2020 Tilen MAJERLE
 *
 * Permission is hereby granted, free of charge, to any person
 * obtaining a copy of this software and associated documentation
 * files (the "Software"), to deal in the Software without restriction,
 * including without limitation the rights to use, copy, modify, merge,
 * publish, distribute, sublicense, and/or sell copies of the Software,
 * and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 */

#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "microsh.h"

#if MICROSH_CFG_CONSOLE_SESSIONS
static int     prv_execute_login(microrl_t* mrl, int argc, const char* const *argv);
static void    prv_clean_array(void *arr, size_t n);
#if MICROSH_CFG_HASHED_PASSWORDS
static uint8_t prv_const_time_cmp(const uint8_t* a, const uint8_t* b, size_t n);
#if MICROSH_CFG_PASSWD_CMD
static size_t  prv_find_credentials(microsh_t* msh, uint32_t login_type);
static int     prv_execute_passwd_start(microsh_t* msh);
static int     prv_execute_passwd_step(microsh_t* msh, const char* input);
#endif /* MICROSH_CFG_PASSWD_CMD */
#endif /* MICROSH_CFG_HASHED_PASSWORDS */
#endif /* MICROSH_CFG_CONSOLE_SESSIONS */

static int     prv_execute(microrl_t* mrl, int argc, const char* const *argv);

/**
 * \brief           Init and prepare Shell stack for operation
 * \note            Function must be called when MCU initializes.
 *
 * \param[in,out]   msh: microSH instance
 * \param[in]       out_fn: String output callback function for microrl
 * \return          \ref microshOK on success, member of \ref microshr_t enumeration otherwise
 */
microshr_t microsh_init(microsh_t* msh, microrl_output_fn out_fn) {
    microshr_t res = microshOK;

    if (msh == NULL || out_fn == NULL) {
        return microshERRPAR;
    }

    memset(msh, 0x00, sizeof(microsh_t));
    if (microrl_init(&msh->mrl, out_fn, prv_execute) != microrlOK) {
        res = microshERR;
    }

    return res;
}

/**
 * \brief           Register new command to shell
 * \param[in,out]   msh: microSH instance
 * \param[in]       arg_num: Maximum number of arguments including command token
 * \param[in]       cmd_name: Command name. This one is used when entering shell command
 * \param[in]       cmd_fn: Function to call on command match
 * \param[in]       desc: Custom command description
 * \return          \ref microshOK on success, member of \ref microshr_t otherwise
 */
microshr_t microsh_cmd_register(microsh_t* msh, size_t arg_num, const char* cmd_name,
                                    microsh_cmd_fn cmd_fn, const char* desc) {
    if (msh == NULL || arg_num == 0 || cmd_name == NULL ||
            cmd_fn == NULL || strlen(cmd_name) == 0) {
        return microshERRPAR;
    }

    /* Check for memory available */
    if (!(msh->cmds_index < MICROSH_ARRAYSIZE(msh->cmds))) {
        return microshERRMEM;
    }

    msh->cmds[msh->cmds_index].name = cmd_name;
    msh->cmds[msh->cmds_index].arg_num = arg_num;
    msh->cmds[msh->cmds_index].cmd_fn = cmd_fn;
    msh->cmds[msh->cmds_index].desc = desc;

    ++msh->cmds_index;

    return microshOK;
}

/**
 * \brief           Delete all registered commands
 * \param[in,out]   msh: microSH instance
 * \return          \ref microshOK on success, member of \ref microshr_t otherwise
 */
microshr_t microsh_cmd_unregister_all(microsh_t* msh) {
    if (msh == NULL) {
        return microshERRPAR;
    }

    memset(msh->cmds, 0x00, sizeof(msh->cmds));
    msh->cmds_index = 0;

    return microshOK;
}

/**
 * \brief           Find command instance using command name
 * \param[in]       msh: microSH instance
 * \param[in]       cmd_name: Command name string
 * \return          Pointer to \ref microsh_cmd_t command instance,
 *                      'NULL' if command not registered
 */
microsh_cmd_t* microsh_cmd_find(microsh_t* msh, const char* cmd_name) {
    if (msh == NULL || cmd_name == NULL || strlen(cmd_name) == 0 ||
            msh->cmds_index == 0) {
        return NULL;
    }

    microsh_cmd_t* cmd = NULL;
    for (size_t i = 0; i < msh->cmds_index; ++i) {
        if (strcmp(msh->cmds[i].name, cmd_name) == 0) {
            cmd = &msh->cmds[i];
            break;
        }
    }

    return cmd;
}

#if MICROSH_CFG_CONSOLE_SESSIONS
#if MICROSH_CFG_HASHED_PASSWORDS
/**
 * \brief           Console sessions initialization
 * \note            Call this function right after microsh_init()
 * \param[in,out]   msh: microSH instance
 * \param[in]       cred: Pointer to array with sessions credentials, each entry holding
 *                      a salt/hash pair produced by the same \p hash_fn (see \ref microsh_hash_password)
 * \param[in]       cred_num: Size of array with sessions credentials
 * \param[in]       hash_fn: Password hash function used to verify entered passwords against
 *                      stored hashes. The library does not implement cryptography itself
 * \param[in]       logged_in_cb: Optional successful log in callback
 * \return          \ref microshOK on success, member of \ref microshr_t otherwise
 */
microshr_t microsh_session_init(microsh_t* msh, const microsh_credentials_t* cred, size_t cred_num,
                                    microsh_hash_fn hash_fn, microsh_logged_in_fn logged_in_cb) {
    if (msh == NULL || cred == NULL || cred_num > MICROSH_CFG_MAX_CREDENTIALS || hash_fn == NULL) {
        return microshERRPAR;
    }

    memcpy(msh->session.credentials, cred, cred_num * sizeof(microsh_credentials_t));
    msh->session.hash_fn = hash_fn;
    msh->session.logged_in_fn = logged_in_cb;
    microsh_session_logout(msh);

    return microshOK;
}

/**
 * \brief           Hash a password using the hash function assigned in \ref microsh_session_init
 * \note            Useful to provision credentials at runtime, for instance from a 'passwd'
 *                      command, without duplicating the hash algorithm choice outside the library
 * \param[in]       msh: microSH instance
 * \param[in]       password: Pointer to password characters to hash
 * \param[in]       password_len: Length of password in units of bytes
 * \param[in]       salt: Pointer to salt to mix with password before hashing, \ref MICROSH_CFG_SALT_LEN bytes long
 * \param[out]      out_hash: Output buffer to write computed hash to, \ref MICROSH_CFG_HASH_LEN bytes long
 * \return          \ref microshOK on success, member of \ref microshr_t otherwise
 */
microshr_t microsh_hash_password(microsh_t* msh, const char* password, size_t password_len,
                                    const uint8_t* salt, uint8_t* out_hash) {
    if (msh == NULL || password == NULL || salt == NULL || out_hash == NULL || msh->session.hash_fn == NULL) {
        return microshERRPAR;
    }

    return msh->session.hash_fn(password, password_len, salt, MICROSH_CFG_SALT_LEN, out_hash);
}

#if MICROSH_CFG_PASSWD_CMD
/**
 * \brief           Assign a callback fired after the built-in 'passwd' command successfully
 *                      changes a user's password
 * \param[in,out]   msh: microSH instance
 * \param[in]       passwd_changed_cb: Callback to assign, use it to persist the new salt/hash
 *                      pair (msh->session.credentials[]) to non-volatile storage
 * \return          \ref microshOK on success, member of \ref microshr_t otherwise
 */
microshr_t microsh_session_set_passwd_changed_cb(microsh_t* msh, microsh_passwd_changed_fn passwd_changed_cb) {
    if (msh == NULL) {
        return microshERRPAR;
    }

    msh->session.passwd_changed_fn = passwd_changed_cb;

    return microshOK;
}
#endif /* MICROSH_CFG_PASSWD_CMD */
#else
/**
 * \brief           Console sessions initialization
 * \note            Call this function right after microsh_init()
 * \param[in,out]   msh: microSH instance
 * \param[in]       cred: Pointer to array with sessions credentials
 * \param[in]       cred_num: Size of array with sessions credentials
 * \param[in]       logged_in_cb: Optional successful log in callback
 * \return          \ref microshOK on success, member of \ref microshr_t otherwise
 */
microshr_t microsh_session_init(microsh_t* msh, const microsh_credentials_t* cred, size_t cred_num,
                                    microsh_logged_in_fn logged_in_cb) {
    if (msh == NULL || cred == NULL || cred_num > MICROSH_CFG_MAX_CREDENTIALS) {
        return microshERRPAR;
    }

    memcpy(msh->session.credentials, cred, cred_num * sizeof(microsh_credentials_t));
    msh->session.logged_in_fn = logged_in_cb;
    microsh_session_logout(msh);

    return microshOK;
}
#endif /* MICROSH_CFG_HASHED_PASSWORDS */

/**
 * \brief           Check session status
 * \param[in,out]   msh: microSH instance
 * \return          '1' if logged in session, '0' otherwise
 */
uint8_t microsh_session_is_logged_in(microsh_t* msh) {
    if (msh == NULL) {
        return 0;
    }

    return msh->session.status.flags.logged_in == 1 ? 1 : 0;
}

/**
 * \brief           Get current console session login type
 * \param[in,out]   msh: microSH instance
 * \return          '0' if logged out, user-defined login type index otherwise
 */
uint32_t microsh_session_get_login_type(microsh_t* msh) {
    if (msh == NULL) {
        return 0;
    }

    return msh->session.status.login_type;
}

/**
 * \brief           This function switches shell to session authentication process
 * \param[in,out]   msh: microSH instance
 * \return          \ref microshOK on success, member of \ref microshr_t otherwise
 */
microshr_t microsh_session_logout(microsh_t* msh) {
    if (msh == NULL) {
        return microshERRPAR;
    }

    msh->session.status.login_type = 0;
    msh->session.status.attempt = MICROSH_CFG_MAX_AUTH_ATTEMPTS;
    msh->session.status.flags.logged_in = 0;
    msh->session.status.flags.passw_wait = 0;
    microrl_set_execute_callback(&msh->mrl, prv_execute_login);

    return microshOK;
}

/**
 * \brief           Session authentication process execute callback
 * \param[in]       mrl: \ref microrl_t working instance
 * \param[in]       argc: argument count
 * \param[in]       argv: pointer array to token string
 * \return          \ref microshEXEC_OK on success, member of
 *                      \ref microsh_execr_t enumeration otherwise
 */
static int prv_execute_login(microrl_t* mrl, int argc, const char* const *argv) {
    microsh_t* msh = (microsh_t*)mrl;

    /* Check for empty command buffer */
    if (argc == 0) {
        return microshEXEC_NO_CMD;
    }

    uint8_t i = 0;

    while (i < argc) {
        if (strcmp(argv[i], "login") == 0) {
            if (!(++i < argc)) {
                mrl->out_fn(mrl, "Enter your username after 'login' command"MICRORL_CFG_END_LINE);
                return microshEXEC_ERROR;
            }

            for (size_t j = 0; j < MICROSH_ARRAYSIZE(msh->session.credentials); ++j) {
                if (strcmp(argv[i], msh->session.credentials[j].username) == 0) {
                    microrl_set_echo(&msh->mrl, MICRORL_ECHO_OFF);
                    msh->session.status.login_type = msh->session.credentials[j].login_type;
                    msh->session.status.flags.passw_wait = 1;
                    prv_clean_array((void*)argv[i], strlen(argv[i]));

                    mrl->out_fn(mrl, "Enter the password:"MICRORL_CFG_END_LINE);
                    return microshEXEC_OK;
                }
            }

            prv_clean_array((void*)argv[i], strlen(argv[i]));
            mrl->out_fn(mrl, "Wrong username! Try again"MICRORL_CFG_END_LINE);
            return microshEXEC_ERROR;
        } else if (msh->session.status.flags.passw_wait) {
            size_t j;
            for (j = 0; j < MICROSH_ARRAYSIZE(msh->session.credentials); ++j) {
               if (msh->session.status.login_type == msh->session.credentials[j].login_type) {
                   break;
               }
            }

#if MICROSH_CFG_HASHED_PASSWORDS
            uint8_t computed_hash[MICROSH_CFG_HASH_LEN];
            microshr_t hash_res = msh->session.hash_fn(argv[i], strlen(argv[i]),
                                                            msh->session.credentials[j].salt,
                                                            MICROSH_CFG_SALT_LEN, computed_hash);
            uint8_t match = hash_res == microshOK
                && prv_const_time_cmp(computed_hash, msh->session.credentials[j].hash, MICROSH_CFG_HASH_LEN);
            prv_clean_array(computed_hash, sizeof(computed_hash));
#else
            uint8_t match = strcmp(argv[i], msh->session.credentials[j].password) == 0;
#endif /* MICROSH_CFG_HASHED_PASSWORDS */

            if (match) {
                msh->session.status.flags.passw_wait = 0;
                msh->session.status.flags.logged_in = 1;
                prv_clean_array((void*)argv[i], strlen(argv[i]));
                microrl_set_echo(&msh->mrl, MICRORL_ECHO_ON);
                microrl_set_execute_callback(mrl, prv_execute);
                mrl->out_fn(mrl, "Logged In!"MICRORL_CFG_END_LINE);

                /* Call post log in callback if exist */
                if (msh->session.logged_in_fn != NULL) {
                    msh->session.logged_in_fn(msh);
                }

                return microshEXEC_OK;
            }

            mrl->out_fn(mrl, "Wrong password! ");
            if (--msh->session.status.attempt == 0) {
                mrl->out_fn(mrl, "Try to Log in again"MICRORL_CFG_END_LINE);
                msh->session.status.login_type = 0;
                msh->session.status.flags.passw_wait = 0;
                msh->session.status.attempt = MICROSH_CFG_MAX_AUTH_ATTEMPTS;
                microrl_set_echo(&msh->mrl, MICRORL_ECHO_ON);
            } else {
                mrl->out_fn(mrl, "Try again"MICRORL_CFG_END_LINE);
            }
            prv_clean_array((void*)argv[i], strlen(argv[i]));
            return microshEXEC_ERROR;
        } else {
            /* Try to execute registered logged out commands */
            if (prv_execute(mrl, argc, argv) != microshEXEC_OK) {
                /* There are no such registered logged out commands */
                mrl->out_fn(mrl, "You need to Log In! Type 'login YOUR_USERNAME'"MICRORL_CFG_END_LINE);
                return microshEXEC_ERROR;
            }
        }
        ++i;
    }

    return microshEXEC_OK;
}

/**
 * \brief           Safe array cleanup. Unlike memset() this function
 *                      is not removed by compiler optimizations
 * \param[out]      arr: Array with data to clear
 * \param[in]       n: Array length
 */
static void prv_clean_array(void *arr, size_t n)
{
    uint8_t* p = (uint8_t*)arr;
    while (n--) {
        *p++ = 0x00;
    }
}

#if MICROSH_CFG_HASHED_PASSWORDS
/**
 * \brief           Constant-time buffer comparison
 * \note            Unlike memcmp(), execution time does not depend on the position of the
 *                      first mismatching byte, which mitigates password hash timing attacks
 * \param[in]       a: First buffer to compare
 * \param[in]       b: Second buffer to compare
 * \param[in]       n: Number of bytes to compare
 * \return          '1' if buffers are equal, '0' otherwise
 */
static uint8_t prv_const_time_cmp(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;

    for (size_t i = 0; i < n; ++i) {
        diff |= a[i] ^ b[i];
    }

    return diff == 0;
}

#if MICROSH_CFG_PASSWD_CMD
/**
 * \brief           Find the credentials entry matching a login type
 * \param[in]       msh: microSH instance
 * \param[in]       login_type: Login type to look for
 * \return          Index into msh->session.credentials[], or its array size if not found
 */
static size_t prv_find_credentials(microsh_t* msh, uint32_t login_type) {
    size_t j;

    for (j = 0; j < MICROSH_ARRAYSIZE(msh->session.credentials); ++j) {
        if (msh->session.credentials[j].login_type == login_type) {
            break;
        }
    }

    return j;
}

/**
 * \brief           'passwd' command entry point: starts the interactive password change flow
 * \note            Mimics the Unix passwd(1) prompts: current password, new password, retype
 * \param[in]       msh: microSH instance
 * \return          \ref microshEXEC_OK on success, member of \ref microsh_execr_t enumeration otherwise
 */
static int prv_execute_passwd_start(microsh_t* msh) {
    if (!microsh_session_is_logged_in(msh)) {
        msh->mrl.out_fn(&msh->mrl, "You must log in first"MICRORL_CFG_END_LINE);
        return microshEXEC_ERROR;
    }

    microrl_set_echo(&msh->mrl, MICRORL_ECHO_OFF);
    msh->session.passwd_step = microshPASSWD_STEP_CURRENT;
    msh->mrl.out_fn(&msh->mrl, "Current password:"MICRORL_CFG_END_LINE);

    return microshEXEC_OK;
}

/**
 * \brief           Advance the 'passwd' command state machine by one typed line
 * \note            The new password's salt is the credential's existing salt: the library
 *                      does not implement or assume any RNG, so it never generates a fresh
 *                      one on its own. This is a minor, well understood trade-off (it only
 *                      matters if an attacker already captured the old salt before this
 *                      change), not a correctness issue with the hashing itself
 * \param[in,out]   msh: microSH instance
 * \param[in]       input: Line typed by the user for the current step
 * \return          \ref microshEXEC_OK on success, member of \ref microsh_execr_t enumeration otherwise
 */
static int prv_execute_passwd_step(microsh_t* msh, const char* input) {
    size_t idx = prv_find_credentials(msh, msh->session.status.login_type);
    uint8_t step_ok = idx < MICROSH_ARRAYSIZE(msh->session.credentials);

    switch (msh->session.passwd_step) {
        case microshPASSWD_STEP_CURRENT: {
            uint8_t computed_hash[MICROSH_CFG_HASH_LEN];

            step_ok = step_ok
                && msh->session.hash_fn(input, strlen(input), msh->session.credentials[idx].salt,
                                            MICROSH_CFG_SALT_LEN, computed_hash) == microshOK
                && prv_const_time_cmp(computed_hash, msh->session.credentials[idx].hash, MICROSH_CFG_HASH_LEN);
            prv_clean_array(computed_hash, sizeof(computed_hash));
            prv_clean_array((void*)input, strlen(input));

            if (!step_ok) {
                msh->mrl.out_fn(&msh->mrl, "Incorrect password"MICRORL_CFG_END_LINE);
                msh->session.passwd_step = microshPASSWD_STEP_NONE;
                microrl_set_echo(&msh->mrl, MICRORL_ECHO_ON);
                return microshEXEC_ERROR;
            }

            msh->session.passwd_step = microshPASSWD_STEP_NEW;
            msh->mrl.out_fn(&msh->mrl, "New password:"MICRORL_CFG_END_LINE);
            return microshEXEC_OK;
        }

        case microshPASSWD_STEP_NEW: {
            step_ok = step_ok && strlen(input) > 0;
            if (step_ok) {
                step_ok = msh->session.hash_fn(input, strlen(input), msh->session.credentials[idx].salt,
                                                    MICROSH_CFG_SALT_LEN, msh->session.passwd_hash) == microshOK;
            }
            prv_clean_array((void*)input, strlen(input));

            if (!step_ok) {
                msh->mrl.out_fn(&msh->mrl, "Password unchanged"MICRORL_CFG_END_LINE);
                msh->session.passwd_step = microshPASSWD_STEP_NONE;
                microrl_set_echo(&msh->mrl, MICRORL_ECHO_ON);
                return microshEXEC_ERROR;
            }

            msh->session.passwd_step = microshPASSWD_STEP_CONFIRM;
            msh->mrl.out_fn(&msh->mrl, "Retype new password:"MICRORL_CFG_END_LINE);
            return microshEXEC_OK;
        }

        case microshPASSWD_STEP_CONFIRM: {
            uint8_t computed_hash[MICROSH_CFG_HASH_LEN];

            step_ok = step_ok
                && msh->session.hash_fn(input, strlen(input), msh->session.credentials[idx].salt,
                                            MICROSH_CFG_SALT_LEN, computed_hash) == microshOK
                && prv_const_time_cmp(computed_hash, msh->session.passwd_hash, MICROSH_CFG_HASH_LEN);
            prv_clean_array(computed_hash, sizeof(computed_hash));
            prv_clean_array((void*)input, strlen(input));

            msh->session.passwd_step = microshPASSWD_STEP_NONE;
            microrl_set_echo(&msh->mrl, MICRORL_ECHO_ON);

            if (!step_ok) {
                prv_clean_array(msh->session.passwd_hash, sizeof(msh->session.passwd_hash));
                msh->mrl.out_fn(&msh->mrl, "Passwords do not match, unchanged"MICRORL_CFG_END_LINE);
                return microshEXEC_ERROR;
            }

            memcpy(msh->session.credentials[idx].hash, msh->session.passwd_hash, MICROSH_CFG_HASH_LEN);
            prv_clean_array(msh->session.passwd_hash, sizeof(msh->session.passwd_hash));
            msh->mrl.out_fn(&msh->mrl, "Password updated"MICRORL_CFG_END_LINE);

            /* Call post password change callback if exist */
            if (msh->session.passwd_changed_fn != NULL) {
                msh->session.passwd_changed_fn(msh, msh->session.status.login_type);
            }

            return microshEXEC_OK;
        }

        default: {
            msh->session.passwd_step = microshPASSWD_STEP_NONE;
            microrl_set_echo(&msh->mrl, MICRORL_ECHO_ON);
            return microshEXEC_ERROR;
        }
    }
}
#endif /* MICROSH_CFG_PASSWD_CMD */
#endif /* MICROSH_CFG_HASHED_PASSWORDS */
#endif /* MICROSH_CFG_CONSOLE_SESSIONS */

/**
 * \brief           Command execute callback general function
 * \param[in]       mrl: \ref microrl_t working instance
 * \param[in]       argc: argument count
 * \param[in]       argv: pointer array to token string
 * \return          \ref microshEXEC_OK on success, member of
 *                      \ref microsh_execr_t enumeration otherwise
 */
static int prv_execute(microrl_t* mrl, int argc, const char* const *argv) {
    microsh_cmd_t* cmd = NULL;
    microsh_t* msh = (microsh_t*)mrl;

#if MICROSH_CFG_CONSOLE_SESSIONS && MICROSH_CFG_HASHED_PASSWORDS && MICROSH_CFG_PASSWD_CMD
    /* Currently in the middle of a 'passwd' prompt: treat the whole line as its answer */
    if (msh->session.passwd_step != microshPASSWD_STEP_NONE) {
        if (argc == 0) {
            return microshEXEC_NO_CMD;
        }
        return prv_execute_passwd_step(msh, argv[0]);
    }
#endif /* MICROSH_CFG_CONSOLE_SESSIONS && MICROSH_CFG_HASHED_PASSWORDS && MICROSH_CFG_PASSWD_CMD */

    /* Check for empty command buffer */
    if (argc == 0) {
        return microshEXEC_NO_CMD;
    }

#if MICROSH_CFG_CONSOLE_SESSIONS && MICROSH_CFG_HASHED_PASSWORDS && MICROSH_CFG_PASSWD_CMD
    /* 'passwd' is reserved by the library, like 'login' */
    if (strcmp(argv[0], "passwd") == 0) {
        return prv_execute_passwd_start(msh);
    }
#endif /* MICROSH_CFG_CONSOLE_SESSIONS && MICROSH_CFG_HASHED_PASSWORDS && MICROSH_CFG_PASSWD_CMD */

    /* Check for command */
    if (msh->cmds_index > 0) {
        size_t arg_len = strlen(argv[0]);

        /* Process all commands */
        for (size_t i = 0; i < msh->cmds_index; ++i) {
            if (arg_len == strlen(msh->cmds[i].name) && strncmp(msh->cmds[i].name, argv[0], arg_len) == 0) {
                cmd = &msh->cmds[i];
                break;
            }
        }
    }

    /* Valid command ready? */
    if (cmd == NULL) {
        return microshEXEC_ERROR_UNK_CMD;
    }

    /* Check for arguments */
    if (argc > (int)cmd->arg_num) {
        return microshEXEC_ERROR_MAX_ARGS;
    }

    /* Run the command */
    if (argc == 2 && argv[1][0] == '-' && argv[1][1] == 'h' && argv[1][2] == '\0') {
        mrl->out_fn(mrl, cmd->desc);
        mrl->out_fn(mrl, MICRORL_CFG_END_LINE);
    } else {
        cmd->cmd_fn(msh, argc, argv);
    }

    return microshEXEC_OK;
}

/**
 * \brief           Hook called after command execution
 * \param[in,out]   mrl: \ref microrl_t working instance
 * \param[in]       res: Return value of the command execution callback
 * \param[in]       argc: Number of arguments in command line
 * \param[in]       argv: Pointer to argument list
 */
void post_exec_hook(microrl_t* mrl, int res, int argc, const char* const *argv) {
    MICROSH_UNUSED(argc);

#if MICROSH_CFG_LOGGING_CMD_EXEC_RESULT
    microsh_execr_t exec_res = (microsh_execr_t)res;

    if (exec_res > microshEXEC_ERROR) {
        mrl->out_fn(mrl, argv[0]);
        mrl->out_fn(mrl, ": ");

        switch (exec_res) {
            case microshEXEC_ERROR_UNK_CMD: {
                mrl->out_fn(mrl, "Unknown command"MICRORL_CFG_END_LINE);
                break;
            }
            case microshEXEC_ERROR_MAX_ARGS: {
                mrl->out_fn(mrl, "Too many arguments"MICRORL_CFG_END_LINE);
                break;
            }
            default:
                break;
        }
    }
#endif /* MICROSH_CFG_LOGGING_CMD_EXEC_RESULT */
}
