# Changelog


## Develop

1.  Add hashed password support for console sessions
    - New `MICROSH_CFG_HASHED_PASSWORDS` config macro (default `1`) selects between the two mutually exclusive `microsh_credentials_t` layouts and `microsh_session_init()` signatures:
        - Enabled (default): `microsh_credentials_t` stores a `salt`/`hash` byte pair instead of a plain text password, sized via new `MICROSH_CFG_SALT_LEN`/`MICROSH_CFG_HASH_LEN` config macros. `microsh_session_init()` takes an extra `microsh_hash_fn` callback used to verify logins; the library never implements cryptography itself, the application assigns its own hash implementation (SHA-256, HMAC, hardware crypto peripheral, ...). Add `microsh_hash_password()` API to hash a password with the registered hash function, useful to provision credentials at runtime (e.g. from a `passwd` command). Password comparison during login is done in constant time
        - Disabled: unchanged from previous releases, `microsh_credentials_t` stores a plain text password compared with `strcmp()`
    - Breaking change for existing `MICROSH_CFG_CONSOLE_SESSIONS` users: set `MICROSH_CFG_HASHED_PASSWORDS` to `0` to keep the previous plain text behavior unmodified
2.  Add built-in `passwd` command, gated by new `MICROSH_CFG_PASSWD_CMD` config macro (default `1`, requires `MICROSH_CFG_HASHED_PASSWORDS`)
    - `passwd` is now reserved by the library, like `login`. A logged in user can run it to change their own password, following the same three-prompt flow as the Unix `passwd(1)` command: current password (re-verified), new password, retype new password (aborts unchanged on any mismatch)
    - The change only ever happens in RAM (`msh->session.credentials[]`). Add `microsh_session_set_passwd_changed_cb()` API to assign an optional `microsh_passwd_changed_fn` callback, fired after a successful change so the application can persist the new salt/hash pair to non-volatile storage
    - The new password reuses the credential's existing salt rather than generating a fresh one, since the library does not implement or assume any RNG



## v1.3.1

1.  Update `microrl-remaser` command line library to `v2.4.2`


## v1.3.0

1.  Update `microrl-remaser` command line library to `v2.4.1`


## v1.2.0

1.  Update `microrl-remaser` command line library to `v2.3.0`
2.  Fix all possible warnings at compilation
3.  Add Makefile for STM32 example


## v1.1.1

1.  Fix possible commands array overflow when registering too many commands

## v1.1.0

1.  Change names for command-related APIs
    - There is a mistake in the accepted naming of command-related APIs. This breaks backwards compatibility, making it wrong to make these changes in a minor update. However, due to the unpopularity of the library, one can take such liberties
2.  Add new useful APIs
    - Add command find API `microsh_cmd_find()`. Using this API you can find by command name the registered command entry
    - Add logged in check API `microsh_session_is_logged_in()`. Using this API you can check current session status: logged in or logged out.
    - Add get current session login type API `microsh_session_get_login_type()`. Using this API you can get user-defined session login type to find out which username you are authorized

## v1.0.0

First release

1.  Add maximum number of arguments for each command with a check for exceeding the maximum number of arguments
2.  Add command result codes
3.  Added minimal post command execute implementation with optional execution error logging
4.  Add deleting of all registered commands API
5.  Update `microrl-remaser` command line library to `v2.2.2`
6.  Implement console sessions for implementing multi-user work of the shell
    - The `login` command is reserved by the library and should not be used by the user
    - After initializing the library, it is necessary to initialize sessions by session credentials
    - Password input is masked with `*` character (echo is disabled)
    - After authorization, for each user can be assigned different commands depending on the privileges.
    - Optionally, some set of commands can be registered that available during authorization process

## v0.1.0

Minimal working implementation
