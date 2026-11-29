import socket
import threading
import base64
import hashlib
import hmac
import secrets
import time
from typing import Tuple

PORT = 50008
BROADCAST_IP = '255.255.255.255'

#INComingREQuest data
increq_username = ""
increq_message = ""
increq_ip = ""

debug = False

commands = [
    "/help",
    "/tellraw",
    "/broadcast",
    "/acceptreq",
    "/declinereq",
    "/reqdetails",
    "/getpassword",
    "/whisper",
    "/debug"
]

def _derive_keys(password: str, salt: bytes) -> Tuple[bytes, bytes]:
    """Derives separate encryption and MAC keys from a text password using PBKDF2."""
    # 600,000 iterations protects against brute-force password guessing
    master_key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations=600_000,
        dklen=64,  # 32 bytes for encryption + 32 bytes for HMAC
    )
    return master_key[:32], master_key[32:]


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
  """Generates a pseudo-random keystream using SHA-256 in counter mode."""
  stream = bytearray()
  counter = 0
  while len(stream) < length:
    block = hashlib.sha256(
        enc_key + nonce + counter.to_bytes(8, "big")
    ).digest()
    stream.extend(block)
    counter += 1
  return bytes(stream[:length])


def encrypt_with_password(message: str, password: str) -> str:
  salt = secrets.token_bytes(16)
  nonce = secrets.token_bytes(16)
  enc_key, mac_key = _derive_keys(password, salt)

  plaintext = message.encode("utf-8")
  stream = _keystream(enc_key, nonce, len(plaintext))
  ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))

  # Authenticate salt + nonce + ciphertext so any tampering is caught
  tag = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()

  # Bundle salt (16B) + nonce (16B) + tag (32B) + ciphertext into one base64 string
  token = base64.urlsafe_b64encode(salt + nonce + tag + ciphertext)
  return token.decode("utf-8")


def decrypt_with_password(token: str, password: str) -> str:
  data = base64.urlsafe_b64decode(token)

  # Unpack the embedded salt, nonce, authentication tag, and ciphertext
  salt = data[:16]
  nonce = data[16:32]
  tag = data[32:64]
  ciphertext = data[64:]

  enc_key, mac_key = _derive_keys(password, salt)

  # Verify password and integrity before decrypting
  expected_tag = hmac.new(
      mac_key, salt + nonce + ciphertext, hashlib.sha256
  ).digest()
  if not hmac.compare_digest(tag, expected_tag):
    raise ValueError("Wrong password or corrupted/tampered message.")

  stream = _keystream(enc_key, nonce, len(ciphertext))
  plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream))
  return plaintext.decode("utf-8")

def get_local_ip():
    """Finds the machine's primary LAN IP to filter out self-echoes."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Doesn't actually send packets; just resolves the routing interface
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = '127.0.0.1'
    finally:
        s.close()
    return ip

def listen(sock, my_ip, private_mode, server_name, server_pass, username):
    global increq_message, increq_username, increq_ip, debug
    """Continuously listens for incoming UDP broadcasts."""
    while True:
        ALLOW_LOCAL_MESSAGES = True
        try:
            data, addr = sock.recvfrom(4096)
            # Ignore messages sent by this own machine
            if addr[0] != my_ip or ALLOW_LOCAL_MESSAGES:
                if private_mode:
                    msg = data.decode('utf-8')
                    if msg[0:len(server_name)] == server_name:
                        # the message is a message for us
                        if debug:
                            print("\nencrypted message:")
                            print(msg + "\n")
                        msg = msg.replace(server_name, "")
                        msg = decrypt_with_password(msg, server_pass)
                        print(f"\r{msg}\n> ", end="", flush=True)
                    else:
                        if msg.startswith("BROADCAST/"):
                            msg = msg.replace("BROADCAST/", "")
                            broadcast_data = msg.split("/") # index 0 is user who broadcasted, index 1 is message

                            print(f"-- BROADCAST FROM {broadcast_data[0]}: {broadcast_data[1]}")
                        elif msg.startswith("PSWDRQ/"):
                            msg = msg.replace("PSWDRQ/", "")
                            request_data = msg.split("/") # username, server name, message
                            if request_data[1] == server_name:
                                # this request is for our server
                                increq_username = request_data[0]
                                increq_message = request_data[2]
                                increq_ip = str(addr[0])

                                # show message to user
                                print(f"\n-- PASSWORD REQUEST --\nuser {increq_username} ({increq_ip}) is requesting members of {server_name} for the password to your server.")
                                print(f"{increq_username} provided this message: '{increq_message}'")
                                print("if you accept, you may make the conversation vulnerable to man-in-the-middle attacks.\nonly share if this will not be an issue.")
                                print("your identity will not be revealed by responding to this request. (it is not impossible to find, however.)")
                                print("to accept, type /acceptreq. to review the details of this request, type /reqdetails. to decline, type /declinereq.\n")
                        elif msg.startswith("PSWDRP/"):
                            msg = msg.replace("PSWDRP/", "")
                            reply_data = msg.split("/")

                            if reply_data[0] == increq_username:
                                # the password request was fulfilled by someone
                                print(f"the password request from {increq_username} was accepted by a member of your group.")
                                increq_username = ""
                                increq_message = ""
                                increq_ip = ""

                        elif msg.startswith("PSWDDC/"):
                            msg = msg.replace("PSWDDC/", "")
                            reply_data = msg.split("/")

                            if reply_data[1] == server_name:
                                print(f"the password request from {reply_data[0]} was declined by a member of your group.")
                                increq_username = ""
                                increq_message = ""
                                increq_ip = ""

                        elif debug and not msg.startswith("SRVPING/"):
                            print("recieved a non priv server message!")
                else:
                    msg = data.decode('utf-8')
                    if msg.startswith("WHISPER/"):
                        msg = msg.replace("WHISPER/", "")
                        decoded = ""
                        try:
                            decoded = decrypt_with_password(msg, username)
                            whisp_data = decoded.split("/")
                            print(f"-- WHISPER from {whisp_data[0]}: '{whisp_data[1]}'")
                        except ValueError:
                            if debug:
                                print("recieved a whisper that wasn't for you.")
                        
                    elif msg.startswith("PUBCHAT/"):
                        msg = msg.replace("PUBCHAT/", "")
                        print(f"\r{msg}\n> ", end="", flush=True)
        except Exception:
            break

def private_ping(sock, server_name, server_checksum):
    # broadcast the current private server name and checksum
    while True:
        time.sleep(1)
        msg = "SRVPING/" + server_name + "/" + server_checksum
        payload = msg.encode('utf-8')
        sock.sendto(payload, (BROADCAST_IP, PORT))

def main():
    global increq_message, increq_username, increq_ip, debug
    my_ip = get_local_ip()

    valid = False
    username = ""
    while not valid:
        username = input("enter your username: ").strip() or my_ip
        if "/" in username:
            print("your username cannot contain /.")
        else:
            valid = True

    # Create a UDP socket with address reuse and broadcast enabled
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.bind(('0.0.0.0', PORT))

    private_mode = False
    server_name = ""
    server_pass = ""
    server_checksum = ""
                          # name                   checksum
    available_servers = [["Default (no encryption)", ""], ["Create server", ""]]

    print("Scanning for servers...")
    timer = 0

    # scan for servers
    while timer < 3:
        sock.settimeout(1.0)
        try:
            data, addr = sock.recvfrom(4096)
            msg = data.decode('utf-8')

            if msg.startswith("SRVPING/"):
                # this is a ping
                splitted = msg.replace("SRVPING/", "").split("/") # index 0 will be server name, index 1 will be checksum
                found = False
                
                for server in available_servers:
                    if splitted[0] == server[0]:
                        found = True
                        break

                if not found:
                    entry = [splitted[0], splitted[1]]
                    available_servers.append(entry)
                    timer -= 1
                    print(f"discovered server {entry[0]}")
        except Exception:
            print("no pings")

        timer += 1

    print("\n-----------\n\nserver list:")
   
    for server in available_servers:
        idx = available_servers.index(server)
        print(f"{idx + 1}. {server[0]}")

    sock.settimeout(None)  # clear timeout

    finished_setup = False

    while not finished_setup:
        print("choose a server to connect to (type in the number shown for it)")
        num = -1

        while num == -1:
            try:
                num = int(input("> "))
            except ValueError:
                print("invalid choice!")

        if num <= len(available_servers):
            # the server prolly exists lol
            if num != 1 and num != 2:
                # the server isnt the default public one
                private_mode = True
                server_name = available_servers[num - 1][0]
                server_checksum = available_servers[num - 1][1]

                if input("do you know the password for this server? yes/no: ") == "yes":
                    correct_pass = False
                    while not correct_pass:
                        server_pass = input("Chat password? ")

                        try:
                            if decrypt_with_password(server_checksum, server_pass) == "69420":
                                correct_pass = True
                                print("checksum cleared! correct password!")
                                if input("debug mode? (shows encrypted message, recommended no) yes/no: ") == "yes":
                                    debug = True
                                finished_setup = True
                        except ValueError:
                            print("checksum failed. incorrect password")
                else:
                    # check if user wants to request the password
                    print("would you like to request the password from the servers' users?")
                    print("type 'no' if you do not, otherwise type a message to go with your request.")
                    req_message = input("> ").replace("/", "")
                    if req_message != "no" and req_message != None:

                        # send password request
                        msg = f"PSWDRQ/{username}/{server_name}/{req_message}"
                        payload = msg.encode('utf-8')
                        sock.sendto(payload, (BROADCAST_IP, PORT))

                        print("sent request! waiting for a response...")

                        # listen for password
                        while not finished_setup:
                            data, addr = sock.recvfrom(4096)
                            msg = data.decode('utf-8')

                            if msg.startswith("PSWDRP/"):
                                msg = msg.replace("PSWDRP/", "")
                                reply_data = msg.split("/")

                                if reply_data[0] == username:
                                    print("recieved encrypted password! attempting to decrypt...")
                                    try:
                                        server_pass = decrypt_with_password(reply_data[1], f"{username}{req_message}")
                                    except ValueError:
                                        print("could not decrypt password. exiting...")
                                        exit()

                                    print("decrypted password!")

                                    try:
                                        if decrypt_with_password(server_checksum, server_pass) == "69420":
                                            correct_pass = True
                                            print("checksum cleared! correct password!")
                                            if input("debug mode? (shows encrypted message, recommended no) yes/no: ") == "yes":
                                                debug = True
                                            finished_setup = True
                                        else:
                                            print("checksum failed (however didn't throw an exception). exiting...")
                                            exit()
                                    except ValueError:
                                        print("checksum failed. incorrect password. exiting...")
                                        exit()

                            elif msg.startswith("PSWDDC/"): # password decline
                                msg = msg.replace("PSWDDC/", "") # PSWDDC/target username/server name
                                decline_data = msg.split("/")
                                if decline_data[0] == username and decline_data[1] == server_name:
                                    print("your password request was declined. exiting...")
                                    exit()

                    else:
                        print("exiting, goodbye!")
                        exit()

            elif num == 2:
                # create server
                private_mode = True
                server_name = input("server name? ")
                server_pass = input("server password? ")
                if input("debug mode? (shows encrypted message, recommended no) yes/no: ") == "yes":
                    debug = True
                server_checksum = encrypt_with_password("69420", server_pass)
                print(f"created server! checksum is {server_checksum}")
                finished_setup = True
            else:
                # public server
                finished_setup = True
        else:
            print(f"server {num} doesn't exist!")

    # Start background listener thread
    listener_thread = threading.Thread(target=listen, args=(sock, my_ip, private_mode, server_name, server_pass, username), daemon=True)
    listener_thread.start()

    if private_mode:
        pinger_thread = threading.Thread(target=private_ping, args=(sock, server_name, server_checksum), daemon=True)
        pinger_thread.start()

    if private_mode:
        print(f"\n-------------\nconnected as {username} ({my_ip}) to private chat {server_name}. type a message and press Enter (ctrl+c to quit).\n")
        msg = server_name + encrypt_with_password(f"{username} joined {server_name}", server_pass)
        payload = msg.encode('utf-8')
        sock.sendto(payload, (BROADCAST_IP, PORT))
    else:
        print(f"\n-------------\nConnected as {username} ({my_ip}). type a message and press Enter (ctrl+c to quit).\n")
        msg = f"{username} joined the public chat"
        payload = msg.encode('utf-8')
        sock.sendto(payload, (BROADCAST_IP, PORT))
   
    try:
        while True:
            msg = input("> ")
            if msg.strip():
                if msg.startswith("/help"):
                    for command in commands:
                        print(command)
                elif msg.startswith("/tellraw"):
                    msg = msg.replace("/tellraw ", "")

                    if private_mode:
                        msg = server_name + encrypt_with_password(msg, server_pass)
                    payload = msg.encode('utf-8')
                    sock.sendto(payload, (BROADCAST_IP, PORT))
                    print("tellrawed", msg)

                elif msg.startswith("/broadcast"):
                    msg = msg.replace("/broadcast ", "")
                    msg = f"BROADCAST/{username}/{msg}"

                    payload = msg.encode('utf-8')
                    sock.sendto(payload, (BROADCAST_IP, PORT))

                elif msg.startswith("/acceptreq"):

                    if increq_username != None:
                        encrypted_password = encrypt_with_password(server_pass, f"{increq_username}{increq_message}")
                        msg = f"PSWDRP/{increq_username}/{encrypted_password}"
                        payload = msg.encode('utf-8')
                        sock.sendto(payload, (increq_ip, PORT))
                    else:
                        print("no request to accept!")

                elif msg.startswith("/reqdetails"):
                    print(f"-- PASSWORD REQUEST DETAILS\nfrom: {increq_username}\nip address: {increq_ip}\nfor server: {server_name}\nmessage: {increq_message}")
                    print("to accept, type /acceptreq. to review the details of this request, type /reqdetails. to decline, type /declinereq.\n")

                elif msg.startswith("/declinereq"):
                    msg = f"PSWDDC/{increq_username}/{server_name}"
                    payload = msg.encode('utf-8')
                    sock.sendto(payload, (BROADCAST_IP, PORT))

                elif msg.startswith("/getpassword"):
                    print(f"-- password to {server_name}:")
                    print("printing in 3 seconds...")
                    time.sleep(3)
                    print(f"password: {server_pass}\n")

                elif msg.startswith("/whisper"):
                    msg = msg.replace("/whisper ", "")
                    whisp_target = input("whisper target? ")
                    valid_whisper = False
                    whisp_msg = ""
                    while not valid_whisper:
                        whisp_msg = input("whisper message? ")
                        if "/" in whisp_msg:
                            print("your whisper cannot contain any /s.")
                        else:
                            valid_whisper = True
                    encrypted = encrypt_with_password(f"{username}/{whisp_msg}", whisp_target)
                    msg = f"WHISPER/{encrypted}"

                    payload = msg.encode('utf-8')
                    sock.sendto(payload, (BROADCAST_IP, PORT))

                elif msg.startswith("/debug"):
                    debug = not debug
                    print(f"debug is now {str(debug)}")

                else:
                    if private_mode:
                        msg = server_name + encrypt_with_password(f"[{username}]: {msg}", server_pass)
                        payload = msg.encode('utf-8')
                        sock.sendto(payload, (BROADCAST_IP, PORT))
                    else:
                        payload = f"PUBCHAT/[{username}]: {msg}".encode('utf-8')
                        sock.sendto(payload, (BROADCAST_IP, PORT))
    except KeyboardInterrupt:
        print("\nexiting chat...")

        if private_mode:
            msg = server_name + encrypt_with_password(f"{username} left {server_name}", server_pass)
            payload = msg.encode('utf-8')
            sock.sendto(payload, (BROADCAST_IP, PORT))
        else:
            msg = f"{username} left the public chat"
            payload = msg.encode('utf-8')
            sock.sendto(payload, (BROADCAST_IP, PORT))

    finally:
        sock.close()

if __name__ == "__main__":
    main()