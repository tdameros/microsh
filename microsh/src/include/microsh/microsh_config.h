/**
 * \file            microsh_config.h
 * \brief           microSH default configurations file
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

#ifndef MICROSH_HDR_DEFAULT_CONFIG_H
#define MICROSH_HDR_DEFAULT_CONFIG_H

/* Uncomment to ignore user options (or set macro in compiler flags) */
/* #define MICROSH_IGNORE_USER_OPTS */

/* Include application options */
#ifndef MICROSH_IGNORE_USER_CONFIGS
#include "microsh_user_config.h"
#endif /* MICROSH_IGNORE_USER_CONFIGS */

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \defgroup        MICROSH_CONFIG Configuration
 * \brief           microSH configurations
 * \{
 */

/**
 * \brief           Maximum number of different commands to be registered
 */
#ifndef MICROSH_CFG_NUM_OF_CMDS
#define MICROSH_CFG_NUM_OF_CMDS               10
#endif

/**
  * \brief           Enable logging of command execution result
  */
#ifndef MICROSH_CFG_LOGGING_CMD_EXEC_RESULT
#define MICROSH_CFG_LOGGING_CMD_EXEC_RESULT   1
#endif


/**
 * \brief           Enable console sessions with authentication process
 */
#ifndef MICROSH_CFG_CONSOLE_SESSIONS
#define MICROSH_CFG_CONSOLE_SESSIONS          0
#endif

/**
 * \brief           Maximum number of sessions credentials
 */
#ifndef MICROSH_CFG_MAX_CREDENTIALS
#define MICROSH_CFG_MAX_CREDENTIALS           5
#endif

/**
 * \brief           Number of attempts to enter the session password
 */
#ifndef MICROSH_CFG_MAX_AUTH_ATTEMPTS
#define MICROSH_CFG_MAX_AUTH_ATTEMPTS         3
#endif

/**
 * \brief           Enable hashed session passwords
 * \note            When enabled (default), \ref microsh_credentials_t stores a salt/hash pair
 *                      and \ref microsh_session_init requires a \ref microsh_hash_fn to verify
 *                      logins against it. When disabled, the library falls back to its original,
 *                      simple behavior: \ref microsh_credentials_t stores a clear text password,
 *                      compared as-is. Useful for quick prototyping or systems where the
 *                      threat model does not justify the extra flash/RAM/CPU cost of hashing
 */
#ifndef MICROSH_CFG_HASHED_PASSWORDS
#define MICROSH_CFG_HASHED_PASSWORDS          1
#endif

#if MICROSH_CFG_HASHED_PASSWORDS
/**
 * \brief           Length of a password hash in units of bytes
 * \note            Must match the digest size produced by the \ref microsh_hash_fn
 *                      assigned in \ref microsh_session_init (32 for SHA-256, ...)
 */
#ifndef MICROSH_CFG_HASH_LEN
#define MICROSH_CFG_HASH_LEN                  32
#endif

/**
 * \brief           Length of a per-credential password salt in units of bytes
 */
#ifndef MICROSH_CFG_SALT_LEN
#define MICROSH_CFG_SALT_LEN                  16
#endif

/**
 * \brief           Enable the library's built-in 'passwd' command
 * \note            When enabled (default), 'passwd' becomes a reserved command name (like
 *                      'login'): once logged in, a user can run it to change their own
 *                      password, following the same three-prompt flow as the Unix passwd(1)
 *                      command (current password, new password, retype new password). The
 *                      change is only ever made in RAM; assign a \ref microsh_passwd_changed_fn
 *                      via \ref microsh_session_set_passwd_changed_cb to persist it. Requires
 *                      MICROSH_CFG_HASHED_PASSWORDS, since the result is stored as a fixed-size
 *                      salt/hash pair; there is no safe way to do this for arbitrary-length
 *                      plain text passwords without dynamic allocation
 */
#ifndef MICROSH_CFG_PASSWD_CMD
#define MICROSH_CFG_PASSWD_CMD                1
#endif
#endif /* MICROSH_CFG_HASHED_PASSWORDS */

/**
 * \}
 */

#define MICROSH_VERSION_MAJOR                 2
#define MICROSH_VERSION_MINOR                 0
#define MICROSH_VERSION_PATCH                 0

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* MICROSH_HDR_DEFAULT_CONFIG_H */
