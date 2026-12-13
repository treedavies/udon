Author: Tree Davies https://darkphysics.net

Blog Post: https://darkphysics.net/blog-udon-9-01-26.html


# What is Udon?

* Udon is a minimalist End to End Encrypted (E2EE) message passing
  client/server tool. It utilizes gRPC, Public key cryptography, and
  sqlite3 database.

* Udon provides simple messaging between clients via a centralized server.

* No GUI. Let the command line be thy interface.

* See Setion 7.1 for examples of basic usage.

* A research project built on 20 minutes a day.


# Why does this exist?

This is an experiment to uderstand/learn how to pass End-to-End Encrypted
messages through an intermediary server in the most simple way possible.

Given the numerous instances of betrayal of privacy and trust by for-profit
platforms, what is the simplest way to self host private communications
between known (invited) participants?


# Tested Platforms

This project has been successfully installed and tested on the following:
OS platforms

* Arch Linux

* Debian (Trixie)

* Fedora (43)

* Raspian (Bookworm)

* MacOsX

# Dependencies

* beautifulsoup4

* cffi

* cryptography

* google

* grpcio-tools

* protobuf

* pycparser

* setuptools

* soupsieve

* python-daemon

* psutil


# 0. Installation

Run the following install script. This will install files to
`/usr/bin/udon.d/`

    sudo ./INSTALL.sh

# 1. DNS

A DNS server is required for clients to communicate with the server's FQDN.
Verify the serving host can be found via its hostname and/or DNS record.
You can verify this by running `ping <hostname>` or `dig <hostname>`.

# 2. Initialization

Run the `--init` flag as a regular user.

  `udon --init`

Initialization will perform the following actions:

* Setup a '.udon' directory in your home directory (`/home/$USER/.udon`).
  See Section 11 for directory structure documentation.

* Ask to create test keys. These are used for running the tests.

* Create TLS/SSL Certificates. This will create a self signed cerificate.
  Even if you do not intend to run a server, creating a cert will allow you
  to run the tests. Which is a good idea. The hostname for the cert should match
  the server's DNS record.

  If you have a certificate provided by a Certificate Authority (CA), see
  section 6.1, which explains how to setup with LetsEncrypt Certbot Certs.

# 3. Run the server

Starting the server as a daemon (background) process:

	udon --daemon

Starting the server as a terminal-bound (foreground) process:

	udon --server


# 3.1 Create user keys

The `--create-keys` flag will assist in creating new user keys.

  `udon --create-keys`

verify using `--list-keys`

  `udon --list-keys`

# 3.2 Adding users to the service

On the server host, copy the public keys of the users to
/home/$USER/.udon/keys/server_side_keys/. This allows the server to
authenticate user requests. When the server starts, it will rename
the key files to the MD5sum, as this is how the server identifies
users.

# 3.3 Create channels

Once keys are created, the --create-channel flag will assist in 
creating a channel config which will you allso facilitate communication 
with the server

  `udon --create-channel`

Verify channel creation with `--list-channels` to list channel configs.
Additionally you can inspect a channel by name using `--show`

  `udon --show <channel-name>`

# 4. Run the tests

With the server running, run the tests:

    udon --test

These should all pass. If they don't, please report/create an issue.

# 5. Channel configs

A channel is a configured profile for communication. It identifies the server,
the intended recipeints, message databases, and the keys by which to communicate.
Configs are located in the `/home/$USER/.udon/channel_cfgs/` directory after
`udon --init` is run.

Note: When enabled, the `clean_on_sync` option will delete a user's messages
from the remote server after they have been sync'd to the their client. This
keeps the server storage usage at a minimum and also provides a amall
security value.

The following are examples of bob and sally's channel configs. They are
almost the same with the exception of paths, and key names.

Bob's config for the channel
filename: `bob_and_sally`

    channel = "bob_and_sally"
    client_key_name = 'bob.pub'
    client_private_key = '/home/bob/.udon/keys/client_side_keys/bob'
    client_db_path = '/home/bob/.udon/db/bob.pub-udon-local.db'
    dest_key_name_list = ['bob.pub', 'sally.pub']
    clean_on_sync = 'disable'
    server_fqdn = 'example.net'
    server_port = '50051'
    ssl_root = '/home/bob/.udon/TLS/udonserver.net-root.crt'

Sally's config for the channel
filename: `bob_and_sally`

    channel = "bob_and_sally"
    client_key_name = 'sally.pub'
    client_private_key = '/home/sally/.udon/keys/client_side_keys/sally'
    client_db_path = '/home/sally/.udon/db/sally.pub-udon-local.db'
    dest_key_name_list = ['bob.pub', 'sally.pub']
    clean_on_sync = 'disable'
    server_fqdn = 'example.net'
    server_port = '50051'
    ssl_root = '/home/sally/.udon/TLS/udonserver.net-root.crt'


# 6. server.conf

This file is generated by `udon --init`.

The server's config is located at `/home/$USER/.udon/server.conf`.
This config defines the server's port number, location of database and
certificates.

    server_port = '50051'
    server_db_path  = '/home/<user>/.udon/db/udon-server.db'
    ssl_cert = '/home/<user>/.udon/TLS/localhost/localhost.crt'
    ssl_cert_key = '/home/<user>/.udon/TLS/localhost.pem'

# 6.1 server.conf with Certbot (LetsEncrypt)

To configure the server when your certificate is provided by LetsEncrypt, you can 
find the `ssl_cert` and `ssl_cert_key` at the following paths.

  `/etc/letsencrypt/live/<DOMAIN>/cert.pm` 
  and 
  `/etc/letsencrypt/live/<DOMAIN>/privkey.pem`

Clients should use the `chain.pem` located at `/etc/letsencrypt/live/<DOMAIN>/chain.pem` 
as their channel config's `ssl_root`.


# 7. Command line flags of operation

  TLDR: See next secion 7.1
Usage: udon [options]

Options:

    -h, --help            show this help message and exit

    -m <channel>, --message=<channel>
                          Example: udon --msg <channel>

    -i CLI_INPUT, --input=CLI_INPUT
                          Disables input prompt, and sends -i defined string
                          Example: udon -m <channel> -i 'I like cheese!'

    -p <channel>, --poll=<channel>
                          Query server for new messages. Example: udon --poll
                          <channel>

    -P, --iterated-poll   Continuously query, sync, and display new messages
                          Example: udon --iterated-poll <channel>

    -r <channel>, --read=<channel>
                          Read messages. Example: udon --read <channel>

    -u READ_UNREAD_CHANNEL_MSGS, --unread=READ_UNREAD_CHANNEL_MSGS
                          Read unread messages. Example: udon --unread <channel>

    -n MSG_NUM, --msg-num=MSG_NUM
                          Used with --read. Example: udon --read <channel> -n
                          <number>

    -s <channel>, --sync=<channel>
                          Sync messages from server to client. Example: udon
                          --sync <channel>

    --clean-messages=<channel>
                          Sync messages, then Clean (delete) from server.
                          Example: udon --clean-channel <channel>

    -F <key-md5sum>, --fetch-key=<key-md5sum>
                          udon --fetch-key <md5> --channel <chan-name> --key-
                          name <key-name>

    -l, --list            Example: udon --list

    --server              Start server in foreground. Example: udon --server

    --daemon              Start server as background process. Example: udon
                            --daemon

    --test                Run tests against server. Example: udon --test

    --init                Initialize user enviornment in /home/$USER/.udon/.

    --channel=<channel>   Used with --add, and --drop

    -a <key.pub>, --add=<key.pub>
                          Add public key to channel's recipient list. Example:
                          udon --add <key>.pub --channel <channel>

    -d <key.pub>, --drop=<key.pub>
                          drop (self) public key from channel's recipient list.
                          Example: udon --drop <key>.pub --channel <channel>

    -S <channel>, --show=<channel>
                          Print channel config to screen. Example: udon --show
                          <channel>

    --create-channel      Create a new channel config

    -K <key-name>, --key-name=<key-name>
                          Used with --fetch-key
                          
    -v, --version         udon --version

# 7.1. Command line examples of usage

From Bob's perspective:

    $ udon --message bob_and_sally
    > Free Software, is Free as in Speech, but beer would be nice also.
    >
    Sending...
    Sent: 2/2

    $ udon --poll bob_and_sally
    Key: bob.pub - Local:0 Remote:2

    $ udon --sync bob_and_sally
    sync'd: 2

    $ udon --poll bob_and_sally
    Key: bob.pub - Local:2 Remote:2

    $ udon --unread bob_and_sally -n 2
    #1: 2026-04-08 10:06:02:104942
    [V] sally.pub [bob_and_sally]
    What is Free Software?

    #2: 2026-04-08 10:09:08:307931
    [V] bob.pub [bob_and_sally]
    Free Software, is Free as in Speech, but beer would be nice also.
    LOL :)

    $ udon --clean-messages bob_and_sally
    This operation is DESTRUCTIVE!
    Messages on the server will be sync'ed to the client,
    and then Deleted from the server
    Do you really want to continue? (y/n):y
    Sync'd: 0

    # Continuously poll/sync from server, and print messages to terminal as they arrive.
    $ udon --iterated-poll
    Waiting for messages...

# 9. Add/Drop members from channel

Invite another user to a channel. Using the `--add` flag will send a message
to all members of a channel. When channel members receive this message, their
client will update their channel config to add the new user, and will fetch
the public key if they do not already have it in `/home/<$USER>/.udon/keys/client_side_keys/`
directory.

    $ udon --add <key.pub> --channel <channel>

Members who wish to leave a channel, can drop themselves by calling `--drop`.
This will send a drop message to all channel members, and their client's will
remove the key from their channel config.

    $ udon --drop <key.pub> --channel <channel>

  
# 10. [Informational] The /home/$USER/.udon directory tree

## .udon/keys

User public/private key pairs are written to the
/home/$USER/.udon/keys/(client|server)_side_keys/ directories. The
`client_side_keys` directory is used by the client. Copy the public keys you
intend to communicate with to this direcotry.

NOTE: This directory will also contain your private key. DO NOT SHARE THIS!

The `server_side_keys` directory is used by the server. The server will rename
the files to the md5sum of the key itself.

## .udon/channel_cfgs

This directory contains config files which define communication channels.
See example config in section 5 below.

## .udon/db

This directory contains the sqlite3 message databases

## .udon/TLS

This directory contains the server certificates used to establish Transport
Layer Security (TLS) connections between cleints and server.

## .udon/logs

Server log files. The server only logs errors.


