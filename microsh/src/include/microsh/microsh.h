/**
 * \file            microsh.h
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

#ifndef MICROSH_HDR_H
#define MICROSH_HDR_H

#include <stdint.h>
#include <stddef.h>
#include "microsh_config.h"
#include "microrl.h"

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \defgroup        MICROSH Shell for Embedded Systems library
 * \brief           Shell for embedded systems
 * \{
 */

/**
 * \brief           Unused variable macro
 * \param[in]       x: Unused variable
 */
#define MICROSH_UNUSED(x)           ((void)(x))

/**
 * \brief           Calculate size of statically allocated array
 * \param[in]       x: Input array
 * \return          Number of array elements
 */
#define MICROSH_ARRAYSIZE(x)        (sizeof(x) / sizeof((x)[0]))

/**
 * \brief           MicroSH result enumeration
 */
typedef enum {
    microshOK     = 0x00,                        /*!< Everything OK */
    microshERR    = 0x01,                        /*!< Common error */
    microshERRPAR = 0x02,                        /*!< Parameter error */
    microshERRMEM = 0x03,                        /*!< Memory error */
} microshr_t;

typedef enum {
    microshEXEC_OK             = 0x00,          /*!< Successuful command execute */
    microshEXEC_NO_CMD         = 0x01,          /*!< Execute empty command */

    microshEXEC_ERROR          = 0x10,          /*!< Command execute generic error */
    microshEXEC_ERROR_UNK_CMD  = 0x11,          /*!< Unknown command */
    microshEXEC_ERROR_MAX_ARGS = 0x12,          /*!< To many arguments in command */
} microsh_execr_t;

/* Forward declarations */
struct microsh;

/**
 * \brief           Command execute function prototype
 * \param[in]       msh: microSH instance
 * \param[in]       argc: Number of arguments
 * \param[in]       argv: Pointer to arguments
 * \return          \ref microshEXEC_OK on success, member of
 *                      \ref microsh_execr_t enumeration otherwise
 */
typedef int      (*microsh_cmd_fn)(struct microsh* msh, int argc, const char* const *argv);

/**
 * \brief           Optional successful log in callback
 * \param[in]       msh: microSH instance
 */
typedef void     (*microsh_logged_in_fn)(struct microsh* msh);

#if MICROSH_CFG_CONSOLE_SESSIONS && MICROSH_CFG_HASHED_PASSWORDS
/**
 * \brief           Password hash function prototype
 * \note            The library never implements cryptography itself. It only stores
 *                      salt/hash pairs and compares them, so the application must assign
 *                      an actual hash implementation (e.g. SHA-256, HMAC, ...), for example
 *                      one provided by mbedTLS, tinycrypt or a vendor's hardware crypto peripheral
 * \param[in]       password: Pointer to password characters to hash
 * \param[in]       password_len: Length of password in units of bytes
 * \param[in]       salt: Pointer to salt to mix with password before hashing, \ref MICROSH_CFG_SALT_LEN bytes long
 * \param[in]       salt_len: Length of salt in units of bytes
 * \param[out]      out_hash: Output buffer to write computed hash to, \ref MICROSH_CFG_HASH_LEN bytes long
 * \return          \ref microshOK on success, member of \ref microshr_t enumeration otherwise
 */
typedef microshr_t (*microsh_hash_fn)(const char* password, size_t password_len,
                                        const uint8_t* salt, size_t salt_len, uint8_t* out_hash);
#endif /* MICROSH_CFG_CONSOLE_SESSIONS && MICROSH_CFG_HASHED_PASSWORDS */

#if MICROSH_CFG_CONSOLE_SESSIONS && MICROSH_CFG_HASHED_PASSWORDS && MICROSH_CFG_PASSWD_CMD
/**
 * \brief           Step enumeration of the built-in 'passwd' command state machine
 */
typedef enum {
    microshPASSWD_STEP_NONE    = 0x00,           /*!< Not currently changing password */
    microshPASSWD_STEP_CURRENT = 0x01,           /*!< Waiting for the current password */
    microshPASSWD_STEP_NEW     = 0x02,           /*!< Waiting for the new password */
    microshPASSWD_STEP_CONFIRM = 0x03,           /*!< Waiting for the new password retyped */
} microsh_passwd_step_t;

/**
 * \brief           Optional callback fired after the built-in 'passwd' command successfully
 *                      changes a user's password
 * \note            The change is only ever made to \ref microsh_credentials_t in RAM. Use
 *                      this callback to persist the updated salt/hash pair (msh->session.
 *                      credentials[]) to non-volatile storage, otherwise it reverts to the
 *                      old password on the next reboot
 * \param[in]       msh: microSH instance
 * \param[in]       login_type: Login type of the user whose password was changed
 */
typedef void (*microsh_passwd_changed_fn)(struct microsh* msh, uint32_t login_type);
#endif /* MICROSH_CFG_CONSOLE_SESSIONS && MICROSH_CFG_HASHED_PASSWORDS && MICROSH_CFG_PASSWD_CMD */

/**
 * \brief           Shell command structure
 */
typedef struct {
    const char* name;                           /*!< Command name to search for match */
    size_t arg_num;                             /*!< Maximum number of arguments */
    const char* desc;                           /*!< Command description for help */
    microsh_cmd_fn cmd_fn;                      /*!< Command execute function to call */
} microsh_cmd_t;

#if MICROSH_CFG_CONSOLE_SESSIONS
/**
 * \brief           Console session credentials
 */
typedef struct {
    uint32_t login_type;                         /*!< Type of user-defined console session. `0` is used as LOGGED_OUT type in library! */
    char* username;                              /*!< Username of login type */
#if MICROSH_CFG_HASHED_PASSWORDS
    uint8_t salt[MICROSH_CFG_SALT_LEN];          /*!< Salt mixed with password before hashing */
    uint8_t hash[MICROSH_CFG_HASH_LEN];          /*!< Hash of the password, computed with the session \ref microsh_hash_fn */
#else
    char* password;                              /*!< Password of login type, compared in clear text */
#endif /* MICROSH_CFG_HASHED_PASSWORDS */
} microsh_credentials_t;

/**
 * \brief           Сurrent console session status
 */
typedef struct {
    uint32_t login_type;                         /*!< Type of user-defined console session. `0` is used as LOGGED_OUT type in library! */
    size_t attempt;                              /*!< Password enter attempts counter */
    struct flags {
        uint8_t logged_in    : 1;                /*!< User logged into session */
        uint8_t passw_wait   : 1;                /*!< User exists and is allowed to enter password */
        uint8_t reserved     : 6;
    } flags;
} microsh_session_status_t;

/**
 * \brief           Console session context
 */
typedef struct {
    microsh_credentials_t credentials[MICROSH_CFG_MAX_CREDENTIALS];/*!< All available sessions credentials */
    microsh_session_status_t status;             /*!< Сurrent console session status */
#if MICROSH_CFG_HASHED_PASSWORDS
    microsh_hash_fn hash_fn;                     /*!< Password hash function used to verify credentials */
#endif /* MICROSH_CFG_HASHED_PASSWORDS */
#if MICROSH_CFG_HASHED_PASSWORDS && MICROSH_CFG_PASSWD_CMD
    microsh_passwd_step_t passwd_step;           /*!< Current step of the built-in 'passwd' command, if any */
    uint8_t passwd_hash[MICROSH_CFG_HASH_LEN];   /*!< Hash of the new password, pending retype confirmation */
    microsh_passwd_changed_fn passwd_changed_fn; /*!< Optional callback fired after a successful password change */
#endif /* MICROSH_CFG_HASHED_PASSWORDS && MICROSH_CFG_PASSWD_CMD */
    microsh_logged_in_fn logged_in_fn;           /*!< Successful log in callback */
} microsh_session_t;
#endif /* MICROSH_CFG_CONSOLE_SESSIONS */

/**
 * \brief           MicroSH instance
 */
typedef struct microsh {
    microrl_t         mrl;                       /*!< MicroRL context instance */
    microsh_cmd_t     cmds[MICROSH_CFG_NUM_OF_CMDS]; /*!< Array of all registered commands */
    size_t            cmds_index;                /*!< Registered command index counter */
#if MICROSH_CFG_CONSOLE_SESSIONS
    microsh_session_t session;                   /*!< Console session context instance */
#endif /* MICROSH_CFG_CONSOLE_SESSIONS */
} microsh_t;

microshr_t     microsh_init(microsh_t* msh, microrl_output_fn out_fn);

microshr_t     microsh_cmd_register(microsh_t* msh, size_t arg_num, const char* cmd_name,
                                        microsh_cmd_fn cmd_fn, const char* desc);
microshr_t     microsh_cmd_unregister_all(microsh_t* msh);
microsh_cmd_t* microsh_cmd_find(microsh_t* msh, const char* cmd_name);

#if MICROSH_CFG_CONSOLE_SESSIONS
#if MICROSH_CFG_HASHED_PASSWORDS
microshr_t     microsh_session_init(microsh_t* msh, const microsh_credentials_t* cred, size_t cred_num,
                                        microsh_hash_fn hash_fn, microsh_logged_in_fn logged_in_cb);
microshr_t     microsh_hash_password(microsh_t* msh, const char* password, size_t password_len,
                                        const uint8_t* salt, uint8_t* out_hash);
#if MICROSH_CFG_PASSWD_CMD
microshr_t     microsh_session_set_passwd_changed_cb(microsh_t* msh, microsh_passwd_changed_fn passwd_changed_cb);
#endif /* MICROSH_CFG_PASSWD_CMD */
#else
microshr_t     microsh_session_init(microsh_t* msh, const microsh_credentials_t* cred, size_t cred_num,
                                        microsh_logged_in_fn logged_in_cb);
#endif /* MICROSH_CFG_HASHED_PASSWORDS */
uint8_t        microsh_session_is_logged_in(microsh_t* msh);
uint32_t       microsh_session_get_login_type(microsh_t* msh);
microshr_t     microsh_session_logout(microsh_t* msh);
#endif /* MICROSH_CFG_CONSOLE_SESSIONS */

/**
 * \}
 */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* MICROSH_HDR_H */
