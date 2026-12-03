# EloneAl Remote — Windows User Guide

**Version:** `0.1.0-alpha.9`, status as of December 3, 2026.

## Application editions

- **Full Operator:** connect to remote computers, receive incoming connections, manage your device list, and work with files.
- **Host Standard:** familiar full application interface, but without outbound remote control; permanent ID.
- **Host-only standalone:** compact Host that cannot control other PCs; permanent ID.
- **Temporary Host:** a separate EXE generated using a button in Operator. The server address is embedded, the ID is valid for **24 hours from first registration**, permanent password is disabled, and every session requires manual approval.

## Connecting

1. Launch the appropriate edition. Confirm that **your own** HTTPS server is configured and the device has received an ID.
2. The operator enters the remote computer's nine-digit ID.
3. The remote party accepts the request, or an owner-configured permanent password is used where the edition allows it.
4. Once connected, screen display, mouse, keyboard, text clipboard, and permitted file operations are available.
5. End the session when finished. Disable the permanent password if it is no longer needed.

The ID is a device locator, **not an authentication secret**. Never share private secrets or another user's Windows DPAPI identity.

## Temporary Host for support

A support specialist builds the Operator edition with the generator following [these instructions](../build/host-package.md), selects a server, and creates **one EXE**. The customer does not need a separate JSON file or ZIP. The customer launches the EXE, provides their ID, and manually approves each connection. After the 24-hour period expires, a new Temporary Host EXE is needed.

Hosts generated from different packages use isolated user directories. Private keys and existing passwords are not embedded in the package. Run EXEs only from trusted senders.

## History and address book

Operator includes **Recent**, **Favorites**, and **Address Book** views. You can save a device ID, name it, pin an entry, and request a new connection from its card. Saving a card **does not bypass session authorization**. The address book does not store passwords.

## Windows privileges and service

In the tested installed configuration, the Windows Service allows interaction with the sign-in/lock screen (PIN input has been tested) and the secure desktop. This does not mean every launch mode automatically gains elevated privileges. UAC and administrative-window behavior depend on permissions, service mode, and Windows policy. Portable and Temporary Hosts do not have all the installed service's capabilities.

Do not disable UAC or Windows security protections just to establish a connection.

## Current alpha limitations

Work continues on window and reconnection stability. A signed universal installer and automatic updates have not been announced as ready. macOS, Android, and Linux are not yet released alternatives in this Windows MVP.
