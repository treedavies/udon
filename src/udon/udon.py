#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0
# Copyright (c) 2025 Tree Davies

from optparse import OptionParser
import test_libudon
from signal import signal
from signal import SIGINT
from pathlib import Path
import libudon as udon
import udon_init
import daemon
import tomllib
import json
import time
import sys
import os
import getpass

from test_libudon import Test

def handler(signal_received, frame):
    ''' Handle SIGIN/CTRL-C '''
    sys.exit(' exiting...')


def error_and_exit(msg: str):
	sys.exit(f"Error: {msg}")


def do_start_server(start_daemon=False):
	home_dir = udon.udon_utils.home_dir()
	if home_dir == None:
		error_and_exit("Error: Platform not identified.")

	cfg = os.path.join(home_dir, udon.UDON_SERVER_CONF)
	if not os.path.exists(cfg):
		print(f"Error: server Config not found: {cfg}")
		error_and_exit("Try running: `udon_init.py --init`")

	srv = udon.udon_server()
	print("Server instantiated")
	print("Starting Server")

	if start_daemon:
		with daemon.DaemonContext():
			srv.s_start_server()
	else:
		srv.s_start_server()


def do_check_sync(channel: str) -> int:
	"""
		Poll server for message count and sync the client's 
		message table with server's Tables if there is a difference.
	"""
	cfg_name = channel

	home_dir = udon.udon_utils.home_dir()
	if not home_dir:
		error_and_exit("udon.check_sync(): home_dir() return None")

	cfg_path = f"{home_dir}/{udon.UDON_CHAN_DIR}/{cfg_name}"
	if not os.path.exists(cfg_path):
		error_and_exit(f"udon.check_sync(): config path not found: {cfg_path}")

	cfg = udon.udon_utils.toml_to_dict(cfg_path)
	client = udon.udon_client()
	if not client.c_load_config(cfg):
		error_and_exit("udon.check_sync(): c_load_config() failed")

	rc = udon.udon_DB.init_primary_table(client.client_db_path, client.key_name)
	if rc != 0:
		error_and_exit("udon.check_sync(): udon_DB.init_primary_table() failed")
	rtn = client.c_poll(sync=True)

	clean_on_sync = client.config['clean_on_sync'].lower()
	if rtn > 0 and clean_on_sync == "enable":
		do_clean_channel(options.sync_channel)
		print(f"clean_on_sync: {clean_on_sync}")
	return rtn


def do_poll_check():
	"""
		Poll server for message count
		Reports local vs remote message count
	"""
	cfg = None
	cfg_name = options.poll_channel

	if cfg_name == "":
		error_and_exit(f"udon.poll_check() - config empty string: {cfg_name}")

	home_dir = udon.udon_utils.home_dir()
	if home_dir == None:
		error_and_exit("udon.poll_check() - home_dir() returned None")

	cfg_path = udon.channel_cfg_path(cfg_name)
	if not os.path.exists(cfg_path):
		error_and_exit(f"udon.poll_check() - cfg_path not found: {cfg_path}")

	try:
		cfg = udon.udon_utils.toml_to_dict(cfg_path)
	except Exception as e:
		error_and_exit(f"udon.poll_check() - Failed to open config {cfg_path} - {e}")

	client = udon.udon_client()
	if not client.c_load_config(cfg):
			error_and_exit(f"udon.poll_check() - c_load_config() {cfg}")

	rc = udon.udon_DB.init_primary_table(client.client_db_path, client.key_name)
	if rc != 0:
		error_and_exit(f"udon.poll_check() - udon_DB.init_primary_table {cfg}")
	client.c_poll()


def do_read(read_channel: str, read_unread=False):
	"""
		Read messages from local (client-side) DB
	"""
	if not options.msg_num:
		options.msg_num = 3

	if len(sys.argv) == 4:
		n = sys.argv[3]
		if udon_utils.is_int(n):
			options.msg_num = int(n)

	if not udon.udon_utils.is_int(options.msg_num):
		error_and_exit("udon.read() Requested msg number NOT integer")
	num = int(options.msg_num)

	home_dir = udon.udon_utils.home_dir()
	if home_dir == None:
		error_and_exit("udon.read() home_dir() return None")

	cfg_path = udon.channel_cfg_path(read_channel)
	if not os.path.exists(cfg_path):
		error_and_exit(f"udon.read() channel path NOT found: {cfg_path}")

	try:
		cfg = udon.udon_utils.toml_to_dict(cfg_path)
	except Exception as e:
		error_and_exit(f"udon.read() Failed to open config {cfg_path}:{e}")

	client = udon.udon_client()
	if not client.c_load_config(cfg):
		error_and_exit("udon.read() - client.c_load_config() Failed")

	if not udon.udon_DB.channel_table_exists(client.client_db_path, client.channel_name):
		err = f"udon.read() - channel_table_exists({client.channel_name}) False"
		try_sync = "Try: udon --sync <channel>"
		error_and_exit(f"{err}\n{try_sync}")
	channel_name = f"chan_{client.channel_name}"

	# List of lists
	message_lst = client.c_read(channel_name, num, read_unread=read_unread)
	if message_lst == None:
		error_and_exit("do_read() returned Error")

	for msg in message_lst:
		msg = client.c_decrypt_message(msg)

		msg_num = msg[0]
		time    = msg[1]
		verify  = msg[2]
		key     = msg[3]
		channel = msg[4]
		message = msg[5]
		alias   = msg[6]

		if key in client.hash_to_keyname.keys():
			key = client.hash_to_keyname[key]
			key = key.replace(".pub", "")

		fmtd_out = "".join([f"#{msg_num}: ",
					f"{time}\n",
					f"{verify} ",
					f"[{channel}] ",
					f"{alias}:{key}",
					f"\n{message}\n"])
		print(fmtd_out)

		chan = f"chan_{channel}"
		rtn = client.c_mark_msg_as_read(chan, msg_num)
		if rtn != 0:
			error('do_read() - mark_msg_as_read()')
			return None


def get_input():
	"""
		Receive command line input from user.
		Return when 2 consecutive newlines are input
	"""
	A, B, Z = "", "", ""
	while True:
		A = input("> ")
		if A != "" :
			Z = f"{Z}\n{A}"
		else:
			break
		B = input("> ")
		if B == "":
			break
		else:
			Z = f"{Z}\n{B}"

	if Z.startswith("\n"):
		Z = Z[1:]

	""" Note: strings with new lines break signature verification """
	return Z.strip()


def do_ping_server(options):
	"""
		Ping server of channel
	"""
	home_dir = udon.udon_utils.home_dir()
	cfg = None

	path = udon.channel_cfg_path(options.ping_channel_server)
	if not os.path.exists(path):
		error_and_exit(f"udon.do_ping_server() - Path not found: {path}")

	try:
		cfg = udon.udon_utils.toml_to_dict(path)
	except Exception as e:
		error_and_exit(f"udon.do_ping_server() - config.Config() {e}")

	client = udon.udon_client()
	if not client.c_load_config(cfg):
		error_and_exit("udon.do_ping_server() - c_load_config failure")
	
	resp = client.c_ping()
	if resp == True:
		print(f"{cfg["server_fqdn"]}: Online")
	else:
		print(f"{cfg["server_fqdn"]}: Unavailable")


def do_commit_message(options, add_member="", drop_member=""):
	"""
		Run message (send) commit() workflow
	"""
	home_dir = udon.udon_utils.home_dir()
	cfg = None

	path = udon.channel_cfg_path(options.msg_channel)
	if not os.path.exists(path):
		error_and_exit(f"udon.commit_message() - Path not found: {path}")

	try:
		cfg = udon.udon_utils.toml_to_dict(path)
	except Exception as e:
		error_and_exit(f"udon.commit_message() - config.Config() {e}")

	client = udon.udon_client()
	if not client.c_load_config(cfg):
		error_and_exit("udon.commit_message() - c_load_config failure")

	if add_member != "":
		msg = f"Invited {add_member} to channel"
	elif drop_member != "":
		if client.key_name != drop_member:
			error_and_exit("Only users can drop themselves from a channel...")
		msg = f"{drop_member} has left the channel"
	elif options.cli_input:
		msg = options.cli_input
	else:
		msg = get_input()
		if not msg:
			return

	channel_info = client.gen_channel_struct(add_member=add_member, drop_member=drop_member)
	if not channel_info:
		error_and_exit("gen_channel_struct() returned None")

	sent = 0
	total = len(client.recipients)

	print("Sending...")
	for recipient in client.recipients:
		rtn = client.c_send(recipient, msg, channel_info)
		if rtn == True:
			sent = sent + 1
	print(f"Sent:{sent}/{total}")


def do_clean_channel(chan: str):
	"""
		Delete messages from Server table
		This deletes message content only. An empty table row will remain,
		as to not alter message count.
	"""
	home_dir = udon.udon_utils.home_dir()
	cfg = None

	path = udon.channel_cfg_path(chan)
	if not os.path.exists(path):
		error_and_exit(f"udon.clean() - Path not found: {path}")

	try:
		cfg = udon.udon_utils.toml_to_dict(path)
	except Exception as e:
		error_and_exit(f"udon.clean() - config.Config() {e}")

	local_db_path = cfg['client_db_path']
	if not os.path.exists(local_db_path):
		error_and_exit("udon.clean() - client_db_path not found")

	table_name = f"chan_{chan}"
	msg_count = udon.udon_DB.table_row_count(local_db_path, table_name)
	if msg_count == None:
		error_and_exit("udon.clean() - table_row_count() returned None")

	if not udon.udon_utils.is_int(msg_count):
		error_and_exit("udon.clean() - table_row_count return non int")
	msg_count = str(msg_count).encode()

	client = udon.udon_client()
	if not client.c_load_config(cfg):
		error_and_exit("udon.clean() - c_load_config failure")
	client.c_load_config(cfg)

	key_id = client.key_name
	uuid = udon.udon_utils.generate_uuid()
	uuid_sig = client.c_gen_signature(uuid.encode())
	uuid = uuid.encode()

	rsp = client.c_clean(key_id=key_id, buuid_sig=uuid_sig, buuid=uuid,
					  clean_count=msg_count)


def do_list_channels():
	"""
		Output list of channels, message count, and read status.
	"""
	chan_lst = udon.udon_DB.get_channel_list()
	if chan_lst == None:
		error_and_exit("udon_DB.list_channels() - list_channels returned None")

	db_paths = udon.udon_DB.get_client_db_paths(chan_lst)
	if db_paths == None:
		error_and_exit("udon_DB.list_channels() - get_client_db_paths return None")

	print("Channels:")
	for path in db_paths:
		table_lst = udon.udon_DB.get_table_list(path)
		for table in table_lst:
			if "chan_" in table:
				unread_msgs = udon.udon_DB.channel_new_msg_count(path, table)
				if unread_msgs < 0:
					error_and_exit("udon:list_channels() - channel_new_msg_count() returned < 0")

				total = udon.udon_DB.table_row_count(path, table)
				# verify
				chan = table.replace("chan_","").replace(" ","")
				if unread_msgs > 0:
					chan = f"\033[0;32;48m{chan}\033[0m"
				print(f" * {chan}: Unread:{unread_msgs} Total:{total}")


def output_new_messages(client, chan_lst: list):
	"""
		Iterate over channels and output newly arrived messages.
	"""
	for channel_name in chan_lst:
		chan_name = f'chan_{channel_name}'
		if udon.udon_DB.table_exist(client.client_db_path , chan_name):
			do_read(channel_name, read_unread=True)


def do_iter_poll():
	"""
		Iterate over channel configs.
		and poll the server for new messages.
		If new messages exists, sync and print them.
	"""
	print("Waiting for messages...")
	home_dir = udon.udon_utils.home_dir()
	while (True):
		cfg_file_lst = udon.udon_DB.get_channel_list()
		if cfg_file_lst == None:
			error_and_exit("No channels found.\nExiting...")

		for cfg_name in cfg_file_lst:
			cfg_path = udon.channel_cfg_path(cfg_name)
			if not os.path.exists(cfg_path):
				error_and_exit(f"udon.iter_poll() config not found: {cfg_path}")

			try:
				cfg = udon.udon_utils.toml_to_dict(cfg_path)
			except Exception as e:
				error_and_exit(f"udon.iter_poll(): Failed to open config {cfg}")

			client = udon.udon_client()
			if not client.c_load_config(cfg):
				error_and_exit(f"udon.iter_poll() Failed to open config {cfg}")

			if not client.c_ping():
				error_and_exit("No response from server...")

			r = udon.udon_DB.init_primary_table(client.client_db_path, client.key_name)
			if r != 0:
				error_and_exit(f"udon.iter_poll() init_primary_table {cfg}")

			diff = client.c_poll(sync=True, quiet=True, single_batch=True)
			if diff < 0:
				error_and_exit("Error: udon.iter_poll() - poll() return -1")
			if diff > 0:
				chan_lst = udon.udon_DB.get_channel_list()
				output_new_messages(client, chan_lst)
		time.sleep(1)


def do_fetch_key(key_md5: str, channel: str, fetch_key: str):
	"""
		Fetch key from server
	"""
	home_dir = udon.udon_utils.home_dir()
	cfg = None

	types_lst = [
		(key_md5, str),
		(channel, str),
		(fetch_key, str)]
	if not udon.udon_utils.type_check(types_lst):
		error_and_exit("do_fetch_key() - invalid types")

	if len(key_md5) == 16:
		error_and_exit("do_fetch_key() key md5 invalid lenth")
	key_md5 = key_md5.encode()

	path = udon.channel_cfg_path(channel)
	if not os.path.exists(path):
		error_and_exit(f"udon.do_fetch_key() - Path not found: {path}")

	try:
		cfg = udon.udon_utils.toml_to_dict(path)
	except Exception as e:
		error_and_exit(f"udon.do_fetch_key() - config.Config() {e}")

	client = udon.udon_client()
	if not client.c_load_config(cfg):
		error_and_exit("udon.do_fetch_key() - c_load_config failure")

	key_id = client.key_name
	key_id = client.keyname_to_hash[key_id]
	key_id = key_id.encode()

	""" Generate request ID and signature """
	uuid = udon.udon_utils.generate_uuid()
	req_uuid = uuid.encode()
	req_sig = client.c_gen_signature(req_uuid)

	resp = client.c_fetchkey(key_md5, key_id, req_sig, req_uuid)
	if not resp:
		error_and_exit("c_fetchkey() return None")

	resp_err = resp.error.decode("utf-8")
	if resp_err:
		error_and_exit(f"c_fetchkey() {resp_err}")

	rtnd_key = resp.key.decode("utf-8")
	if rtnd_key:
		home = udon.udon_utils.home_dir()
		keypath = f"{home}/.udon/keys/client_side_keys/{fetch_key}"
		try:
			with open(keypath, "w") as FD:
				FD.write(rtnd_key)
		except Exception as e:
			error_and_exit(f"do_fetch_key(): write key to file {e}")

	if os.path.exists(keypath):
		print(f"Key fetched {keypath}")
	else:
		error_and_exit(f"Key ID fetch failed: {key_md5}")


def do_show_channel(channel: self):
	""" Print channel config to screen """
	if type(channel) == type(str):
		error_and_exit("do_show_channel(): Invalid arg type")
	if channel:
		path = udon.channel_cfg_path(channel)
		if not os.path.exists(path):
			error_and_exit(f"udon.do_show_channel() - Path not found: {path}")
		with open(path, "r") as fd:
			data = fd.readlines()
		data = "".join(data)
		print(data)


def do_list_local_channels():
	""" Print channel config file list to screen """
	home_dir = udon.udon_utils.home_dir()
	chan_dir = f"{home_dir}/.udon/channel_cfgs/"
	dlst = os.listdir(chan_dir)
	print("Channels configs files:")
	for fname in dlst:
		print(f"* {fname}")


def do_create_key():
	i = udon_init.Initialization()
	i.ask_to_create_key()


def do_create_channel():
	""" Create new channel process """
	chan_name = input("\nChannel name?: ")
	if not chan_name:
		error_and_exit("channel name not found")

	if os.path.exists(udon.channel_cfg_path(chan_name)):
		error_and_exit("channel already exists")

	server = input("Server FQDN: ")
	if not server:
		error_and_exit("server FQDN not found")

	""" Verfiy root certificate is present """
	home_dir = udon.udon_utils.home_dir()
	TLS = f"{home_dir}/.udon/TLS/"
	print(f"The server's root cert should be located at:{TLS}")
	root_cert = input(f"Enter name of root certificate for {server}: ")

	if udon.safe_path(TLS, root_cert):
		rt_file_path = f"{TLS}/{root_cert}"
	else:
		error_and_exit(f"Root cert not found in valid path")

	if not os.path.exists(rt_file_path):
		error_and_exit(f"Could not find root cert {rt_file_path}")

	port = input("server port? (defaults to 50051): ")
	if not port:
		port = "50051"

	pub_key = input("Enter you public key name: ")
	if not ".pub" in pub_key:
		error_and_exit("Key name does not end in .pub")

	pub_key_path = udon.client_side_key_path(pub_key)
	if not os.path.exists(pub_key_path):
		error_and_exit("public key not found")
	dest_lst = [pub_key]

	""" Test pub key path """
	if not os.path.exists(udon.client_side_key_path(pub_key)):
		error_and_exit(f"{s}\nPublic key not found")

	""" test private key path """
	pub_key_path = udon.client_side_key_path(pub_key)
	priv_key_path = pub_key_path.replace(".pub", "")
	if not os.path.exists(priv_key_path):
		error_and_exit(f"private key not found: {priv_key_path}")
	priv_key = priv_key_path.split('/')[-1]

	i = udon_init.Initialization()
	successful = i.create_config('create', chan_name, pub_key, priv_key_path, server, dest_lst)
	if not successful:
		error("do_create_channel(): create_config", True)


if __name__ == '__main__':

	euid = os.geteuid()
	if euid == 0:
		error_and_exit("Can not run as root user.\nPlease run as a non-priviledged user.")

	signal(SIGINT, handler)
	user = getpass.getuser()

	parser = OptionParser()

	parser.add_option("-m", "--message", dest="msg_channel",
						help="Example: udon --msg <channel>", metavar="<channel>")

	parser.add_option("-i", "--input", dest="cli_input",
						help="Disables input prompt, and sends -i defined string\nExample: udon -m <channel> -i 'I like cheese!'")

	parser.add_option("-p", "--poll", dest="poll_channel",
						help="Query server for new messages.\nExample: udon --poll <channel>", metavar="<channel>")

	parser.add_option("-P", "--iterated-poll", dest="iterated_poll",
						help="Continuously query, sync, and display new messages\nExample: udon --iterated-poll <channel>", action='store_true')

	parser.add_option("-r", "--read", dest="read_channel",
						help="Read messages.\nExample: udon --read <channel>", metavar="<channel>")

	parser.add_option("-u", "--unread", dest="read_unread_channel_msgs",
						help="Read unread messages.\nExample: udon --unread <channel>", metavar="")

	parser.add_option("-n", "--msg-num", dest="msg_num",
						help="Used with --read.\nExample: udon --read <channel> -n <number>", metavar="")

	parser.add_option("-s", "--sync", dest="sync_channel",
						help="Sync messages from server to client.\nExample: udon --sync <channel>", metavar="<channel>")

	parser.add_option("--clean-messages", dest="clean_messages",
						help="Sync messages, then Clean (delete) from server.\nExample: udon --clean-channel <channel>", metavar="<channel>")

	parser.add_option("-F", "--fetch-key", dest="fetch_key", metavar="<key-md5sum>",
						help="udon --fetch-key <md5> --channel <chan-name> --key-name <key-name>")

	parser.add_option("-l", "--list", dest="list",
						help="Example: udon --list",
						action='store_true')

	parser.add_option("--server", dest="start_server", action='store_true',
	help="Start server in foreground.\nExample: udon --server")

	parser.add_option("--daemon", dest="start_daemon", action='store_true',
	help="Start server as background process.\nExample: udon --daemon")

	parser.add_option("--test", dest="test", action='store_true',
	help="Run tests against server.\nExample: udon --test")

	parser.add_option("--init", dest="init", action='store_true',
	help="Initialize user enviornment in /home/$USER/.udon/.")

	parser.add_option("--channel", dest="channel", metavar="<channel>",
						help="Used with --add, and --drop")

	parser.add_option("-a", "--add", dest="add_key", metavar="<key.pub>",
	help="Add public key to channel's recipient list.\nExample: udon --add <key>.pub --channel <channel>",)

	parser.add_option("-d", "--drop", dest="drop_key", metavar="<key.pub>",
	help="drop (self) public key from channel's recipient list.\nExample: udon --drop <key>.pub --channel <channel>",)

	parser.add_option("-S", "--show", dest="show_channel", metavar="<channel>",
	help="Print channel config to screen.\nExample: udon --show <channel>")

	parser.add_option("--list-channels", dest="list_local_channels", action='store_true',
	help="Print channel config names to screen.\nExample: udon --list-channels")

	parser.add_option("--create-channel", dest="create_channel", action="store_true",
						help="Create a new channel config")

	parser.add_option("-K", "--key-name", dest="key_name", metavar="<key-name>",
	help="Used with --fetch-key")

	parser.add_option("-k", "--list-keys", dest="list_keys", action='store_true',
	help="list local keys and digests. Example: udon --list-keys")

	parser.add_option("--create-key", dest="create_key", action='store_true',
	help="Create user key pair. Example: udon --create-key")

	parser.add_option("--ping", dest="ping_channel_server",
						help="Example: udon --ping <channel>")

	parser.add_option("-v", "--version", dest="version", action='store_true', metavar="", help="udon --version")

	(options, args) = parser.parse_args()

	if options.list_keys:
		home_dir = udon.udon_utils.home_dir()
		client_keys_path = f"{home_dir}/.udon/keys/client_side_keys"
		lst = os.listdir(f"{home_dir}/.udon/keys/client_side_keys")
		print(f"keys at: {client_keys_path}")
		for fname in sorted(lst):
			if fname.endswith('.pub'):
				kpath = f"{client_keys_path}/{fname}"
				md5 = udon.udon_utils.utl_file_md5(kpath)
				print(f" * {md5} {fname}")

	if options.fetch_key:
		if not options.channel:
			error_and_exit("fetch_key: no channel provided")
		if not options.key_name:
			error_and_exit("fetch_key: no key_name provided")
		do_fetch_key(options.fetch_key, options.channel, options.key_name)

	if options.version:
		print("Udon: Version 0.066")

	if options.msg_channel:
		t = Test().check_all_configs()
		do_commit_message(options)

	if options.show_channel:
		do_show_channel(options.show_channel)

	if options.list_local_channels:
		do_list_local_channels()

	if options.add_key:
		s = do_check_sync(options.channel)
		options.msg_channel = options.channel
		do_commit_message(options, add_member=options.add_key)

	if options.drop_key:
		options.msg_channel = options.channel
		do_commit_message(options, drop_member=options.drop_key)

	if options.poll_channel:
		t = Test().check_all_configs()
		do_poll_check()

	if options.read_channel:
		t = Test().check_all_configs()
		do_read(options.read_channel)

	if options.read_unread_channel_msgs:
		t = Test().check_all_configs()
		do_read(options.read_unread_channel_msgs, read_unread=True)

	if options.sync_channel:
		t = Test().check_all_configs()
		s = do_check_sync(options.sync_channel)

	if options.list:
		t = Test().check_all_configs()
		do_list_channels()

	if options.iterated_poll:
		t = Test().check_all_configs()
		do_iter_poll()

	if options.clean_messages:
		t = Test().check_all_configs()
		warning = "This operation is DESTRUCTIVE!\nMessages on the server will be sync'ed to the client,\nand then Deleted from the server."
		confirm = "Do you really want to continue? (y/n):"
		print(warning)
		rsp = input(confirm)
		if rsp.lower() == "y":
			do_check_sync(options.clean_messages)
			do_clean_channel(options.clean_messages)

	if options.start_server:
		t = Test().check_all_configs()
		do_start_server()

	if options.start_daemon:
		t = Test().check_all_configs()
		do_start_server(start_daemon=True)

	if options.test:
		t = test_libudon.Test()
		t.run()

	if options.init:
		i = udon_init.Initialization()
		i.init_env()

	if options.create_channel:
		t = Test().check_all_configs()
		do_create_channel()

	if options.create_key:
		t = Test().check_all_configs()
		do_create_key()

	if options.ping_channel_server:
		t = Test().check_all_configs()
		do_ping_server(options)