# cheetoChat
python peer-to-peer messaging client with (some) encryption for local networks

this is a silly project, do not use for stuff that needs to actually be encrypted

## usage

run the file:<br>
`python cheetoChat.py`

### extending GUI slash commands

The GUI's `PeerChatGUI.command_registry` starts empty. Register commands there
with a handler that accepts a list of parsed arguments:

```python
gui.command_registry.register(
    "command-name",
    handler,
    description="Short description",
    usage="/command-name [arguments]",
)
```

Command arguments are parsed with shell-style quoting, so quoted text is passed
as one argument. Registered command metadata is available through
`gui.command_registry.commands` for extensions that want to list commands.
Unregistered slash commands show an error; messages without a leading slash
continue to be sent as chat messages. No example commands are registered by
default.

### how servers work

when the program refers to "servers", it actually just means a group of clients that have agreed to encrypt their messages with a specified key. <br>
when you are a member of a server, every second your client will send a ping including the server name and a checksum which will decode as 69420 with the correct password <br>
if you try to connect to a server but do not know the password, you can request it from its members.<br>
WARNING: this part is what makes the encryption the most insecure.<br>
to accept the request as a server member, type:<br>
`/acceptreq`<br>
to decline:<br>
`/declinereq`<br>
to view information about it:<br>
`/reqdetails`<br>
when accepting the request, your client will broadcast a semi-encrypted version of the servers' password. however, it is very possible for someone to figure out the key for this encryption. it is not possible to do without modifying the python script or using external software, however.<br>
### all commands
```
/help - lists all commands
/tellraw - sends a message without putting your username at the front
/broadcast - sends an unencrypted message to everyone, even if they are on a different server
/acceptreq - accepts the current password request
/declinereq - declines the current password request
/reqdetails - views details about the password request
/getpassword - shows the password to your current server
```

## disclaimer
do not attempt to use over the internet. only use over a LAN. do not treat this as a thing you can trust to be safe to expose to the internet.