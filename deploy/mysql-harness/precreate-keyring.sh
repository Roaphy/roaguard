#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Ensure the file-based keyring exists before mysqld starts. The wrapper then
# hands control to the image's original entrypoint.
set -e

mkdir -p /var/lib/mysql-keyring
if [ ! -e /var/lib/mysql-keyring/component_keyring_file ]; then
  : >/var/lib/mysql-keyring/component_keyring_file
fi
if [ "$(id -u)" = "0" ]; then
  chown 999:999 /var/lib/mysql-keyring /var/lib/mysql-keyring/component_keyring_file
fi

exec "$@"
