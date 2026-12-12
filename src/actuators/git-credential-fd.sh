#!/bin/sh
# Guard git credential helper (Broker-owned; git.push https mode only). The token never appears in argv, env, a URL or a file
# written here: the Broker opens the 0600 token file itself and hands it to git as an inherited fd (fd 3); this helper only knows
# the NUMBER 3. git runs it as  <this> --host=<allowed host[:port]> --path=<allowed owner/repo> <get|store|erase>
# (credential.useHttpPath=true, so git sends path=). It answers `get` ONLY for protocol=https AND an exact host AND an exact path;
# anything else gets quit=1 (git stops asking; no prompt, no other helper). `store` / `erase` keep nothing (input drained by the
# shell builtin `read`, never copied anywhere). Shell builtins only (read / printf / case): no child process ever sees the token,
# and the single write that carries it is the answer to git on stdout (the intended step).
set -u
want_host='' want_path='' verb=''
for a in "$@"; do
  case $a in
    --host=*) want_host=${a#--host=} ;;
    --path=*) want_path=${a#--path=} ;;
    get|store|erase) verb=$a ;;
    *) exit 1 ;;
  esac
done
proto='' host='' path=''
while IFS= read -r line; do
  case $line in
    '') break ;;
    protocol=*) proto=${line#protocol=} ;;
    host=*) host=${line#host=} ;;
    path=*) path=${line#path=} ;;
  esac
done
[ "$verb" = get ] || exit 0
if [ -z "$want_host" ] || [ -z "$want_path" ] || [ "$proto" != https ] || [ "$host" != "$want_host" ] || [ "$path" != "$want_path" ]; then
  printf 'quit=1\n'; exit 0
fi
tok=''
IFS= read -r tok <&3 || [ -n "$tok" ] || { printf 'quit=1\n'; exit 0; }
[ -n "$tok" ] || { printf 'quit=1\n'; exit 0; }
printf 'username=x-access-token\npassword=%s\n' "$tok"
