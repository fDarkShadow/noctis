#!/bin/sh
# Stand-in for Cacti's script_server.php in realtime mode: start banner, one value per
# command line, exit on "quit".
echo "PHP Script Server has Started - Parent is $1"
while read -r line; do
  case "$line" in
    quit*) echo "PHP Script Server Shutdown request received, exiting"; exit 0 ;;
    *) echo "8675309" ;;
  esac
done
