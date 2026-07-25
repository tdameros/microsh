# MicroSH library demo examples


## Generating console session passwords

`example.c` shows console sessions (`MICROSH_CFG_CONSOLE_SESSIONS`) with `MICROSH_CFG_HASHED_PASSWORDS` enabled (the default): each `microsh_credentials_t` entry stores a salt and a salted SHA-256 hash instead of a plain text password, so no password ever appears in the firmware source.

To generate a salt/hash pair for a new password, build and run the `mkpasswd` host tool:

```sh
$ cc -o mkpasswd mkpasswd.c sha256.c
$ ./mkpasswd 'my-password'
Paste into a microsh_credentials_t entry:
.salt = { 0x.., 0x.., ... },
.hash = { 0x.., 0x.., ... }
```

Paste the printed `.salt`/`.hash` values into the corresponding `microsh_credentials_t` entry (or write them to the target's non-volatile storage), then clear your shell history since the password was typed in clear on the host. `mkpasswd` uses the same salted SHA-256 scheme as `hash_password()` in `example.c`; if your application assigns a different `microsh_hash_fn`, adapt `mkpasswd.c` to match it.

`sha256.c`/`sha256.h` are a minimal, unaudited SHA-256 implementation provided only to demonstrate wiring a real cryptographic hash into `microsh_hash_fn`. Prefer a vetted, hardened implementation (mbedTLS, tinycrypt, a hardware crypto peripheral, ...) in a real product.


## Changing a password at runtime

Once a user is logged in, they can change their own password with the library's built-in `passwd` command (`MICROSH_CFG_PASSWD_CMD`, enabled by default alongside `MICROSH_CFG_HASHED_PASSWORDS`). Like `login`, `passwd` is reserved by the library and does not need to be registered by the application. It follows the same three-prompt flow as the Unix `passwd(1)` command, with echo disabled throughout:

```
> passwd
Current password:
New password:
Retype new password:
Password updated
```

If the current password is wrong, the new password is empty, or the retyped password doesn't match, the command aborts and the old password is left untouched.

The change only ever happens in RAM. `example.c` assigns a `passwd_changed_callback()` via `microsh_session_set_passwd_changed_cb()`, called after a successful change so the application can persist the new salt/hash pair (`msh->session.credentials[]`) to non-volatile storage — otherwise it reverts to the old password on the next reboot.


## STM32 demo

To run the STM32 demo, import the `examples/stm32_example/STM32CubeIDE` project into the STM32CubeIDE workspace and build one of its Build Configurations. No changes are required to build the project.

If you have installed `binutils` and `gcc-arm-none-eabi`, then you can just run the command

```sh
$ make
```

in `examples/stm32_example` forder.

Connect USART to PC (usb-convertor work!) COM-port and open terminal like `minicom` with it COM-port

```sh
$ minicom -c on -D /dev/ttyUSB0 -b 115200
# -c on: turn on color in terminal
# -D /dev/ttyUSB0: your COM-port (virtual if usb-converter is used)
# -b 11520: USART baud rate
```
