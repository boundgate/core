# Logged-on user detection (Windows Active Directory)

*Draft of the help guide (User & Authentication > LDAP Servers, Windows Active Directory server, section
"Logged-on user detection"). Steps as used in the lab on Windows Server 2025.*

Logged-on user detection identifies users on their addresses without asking them to sign in: the firewall reads the
logon events from the Security event log of your domain controllers over **WinRM** (Windows Remote Management) and
maps every user logon to the address of the computer the user logged on from. Nothing is installed on Windows. The
firewall uses a dedicated account that can read the event log and nothing else: it is **not** a domain administrator.
The LDAP server the detection belongs to also resolves the users' groups.

Repeat the steps for **every domain controller** that authenticates users (every DC logs only the logons it
handled).

## 1. Audit policy: log the logon events

The firewall needs these events in the Security log of the domain controllers:

| Event | Meaning | Why |
|---|---|---|
| 4768 | Kerberos ticket-granting ticket (TGT) requested | a user logs on to the domain: user name and client address |
| 4769 | Kerberos service ticket requested | the user is still active (keeps the mapping alive) |
| 4624 | An account was successfully logged on (types 2, 3, 10, 11; 7 on the domain controller itself) | network logons (also NTLM clients), remote desktop, sign-in / unlock on a domain controller |

In **Group Policy Management**, edit the **Default Domain Controllers Policy** (or a policy linked to the Domain
Controllers OU) and enable under *Computer Configuration > Policies > Windows Settings > Security Settings >
Advanced Audit Policy Configuration > Audit Policies*:

- **Account Logon**: *Audit Kerberos Authentication Service* = Success, *Audit Kerberos Service Ticket Operations*
  = Success, *Audit Credential Validation* = Success (optional)
- **Logon/Logoff**: *Audit Logon* = Success

Apply with `gpupdate /force` on the domain controllers and check:

```powershell
auditpol /get /subcategory:"Kerberos Authentication Service","Kerberos Service Ticket Operations","Logon"
```

Size the Security log so it holds at least a few hours of events (Event Viewer > Windows Logs > Security >
Properties, e.g. 256 MB or more on busy domain controllers). The firewall reads new events every few seconds; after a
pause (firewall restart, network outage) it continues where it stopped, as long as the events are still in the log.

## 2. The service account

Create a normal domain user for the firewall, e.g. `svc-events`, with a long random password that does not expire
(or that you rotate together with the firewall setting):

```powershell
New-ADUser -Name 'svc-events' -SamAccountName 'svc-events' -UserPrincipalName 'svc-events@example.com' `
  -Path 'OU=Service Accounts,DC=example,DC=com' -AccountPassword (Read-Host -AsSecureString 'Password') `
  -Enabled $true -PasswordNeverExpires $true -CannotChangePassword $true `
  -Description 'Firewall logged-on user detection: reads the Security log over WinRM'
```

Add it to two built-in groups of the domain (*Builtin* container; on domain controllers they apply to all DCs of the
domain):

```powershell
Add-ADGroupMember -Identity 'Event Log Readers' -Members 'svc-events'
Add-ADGroupMember -Identity 'Remote Management Users' -Members 'svc-events'
```

- **Event Log Readers** may read the Security log (the log's access list grants read to this group:
  `wevtutil gl security` shows `(A;;0x1;;;S-1-5-32-573)` in `channelAccess`).
- **Remote Management Users** may use WinRM.

Do **not** add the account to Domain Admins, Administrators or any other privileged group. It also needs no
"Log on locally" right. The account name starts with `svc-`: the firewall ignores the logons of such accounts by
default (and always ignores its own account), so its own WinRM sessions are never mapped as a user.

### Allowing the account to open a WinRM shell

The firewall runs `wevtutil` in a WinRM command shell. On a default domain controller the WinRM root permission
(`RootSDDL`) only grants Administrators and interactively logged-on users; check it:

```powershell
(Get-Item WSMan:\localhost\Service\RootSDDL).Value
# default: O:NSG:BAD:P(A;;GA;;;BA)(A;;GR;;;IU)S:P(AU;FA;GA;;;WD)(AU;SA;GXGW;;;WD)
```

If `S-1-5-32-580` (Remote Management Users) is not listed, add read and execute for that group (not for the account,
so the permission follows the group membership):

```powershell
$sddl = (Get-Item WSMan:\localhost\Service\RootSDDL).Value
$sddl = $sddl -replace '^(O:NSG:BAD:P)', '$1(A;;GXGR;;;S-1-5-32-580)'
Set-Item WSMan:\localhost\Service\RootSDDL -Value $sddl -Force
```

(Interactive alternative: `winrm configSDDL default`, add *Remote Management Users* with *Read* and *Execute*.)

## 3. WinRM over HTTPS (recommended)

Use HTTPS (port 5986): it encrypts the connection and lets the firewall verify that it talks to the real domain
controller. The domain controller needs a certificate for its fully qualified name with the *Server Authentication*
purpose. With Active Directory Certificate Services every DC usually has one already (template *Domain Controller* /
*Kerberos Authentication*):

```powershell
Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.1' } |
  Select-Object Subject, Thumbprint, NotAfter, DnsNameList
```

Create the HTTPS listener with that certificate (replace the host name and thumbprint):

```powershell
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * `
  -HostName 'dc1.example.com' -CertificateThumbPrint '<thumbprint>' -Force
winrm enumerate winrm/config/listener
```

When the certificate is renewed, point the listener to the new thumbprint
(`Set-Item WSMan:\localhost\Listener\<listener>\CertificateThumbprint <new>`), else the firewall reports a
certificate error.

For tests without a trusted certificate, certificate verification can be switched off (the connection is still
encrypted, but the domain controller is not authenticated). Without any certificate, use HTTP (next section).

### Alternative: WinRM over HTTP (port 5985)

If the domain controllers have no certificate for WinRM, the firewall can use WinRM over HTTP instead. Every domain
controller already has the HTTP listener on port 5985 (created by `Enable-PSRemoting` / `winrm quickconfig`, enabled
by default on Windows Server); check it with:

```powershell
winrm enumerate winrm/config/listener    # Transport = HTTP, Port = 5985
```

The firewall logs on with Kerberos or NTLM (section 3a) and uses its message encryption: the logon and every message
(the commands and the events read) are encrypted, the same way PowerShell remoting protects HTTP connections. Do
**not** set `AllowUnencrypted`: it stays `false` (the default), the firewall never sends anything unencrypted.

What HTTP does **not** give you: there is no certificate. With **Kerberos** that is fine: the domain controller
proves its identity with its Kerberos key (mutual authentication). With **NTLM** the firewall cannot verify that the
host answering on the domain controller's address is really your domain controller: someone able to redirect that
traffic could answer instead (NTLM does not authenticate the server to the client) and feed the firewall false
logons. Prefer HTTPS or Kerberos; with HTTP and NTLM keep the path between the firewall and the domain controllers on
trusted networks and restrict the port to the firewall (step 4).

If the domain controller refuses the connection (a policy that requires HTTPS, or the HTTP listener removed), the
editor's test reports *the domain controller refused the encrypted HTTP connection*; use HTTPS then.

### 3a. Authentication: Kerberos (recommended) or NTLM

With **Kerberos** the firewall gets a ticket for the account from the domain controllers with the stored password
and logs on to WinRM with it; the domain controller proves its identity too. Nothing changes on Windows:

- **No domain join and no keytab** on the firewall. It writes its own Kerberos configuration (realm = the AD domain in
  upper case, taken from the LDAP server's base DN, e.g. `DC=ad,DC=example,DC=com` -> `AD.EXAMPLE.COM`; the listed
  domain controllers as KDCs, others found through DNS) and keeps one ticket cache per LDAP server, readable by root
  only, renewed before the ticket expires.
- **Domain controllers by name (FQDN)**, e.g. `dc1.ad.example.com`, as registered in the domain: Kerberos finds the
  service by the name (`HTTP/dc1.ad.example.com`, covered by the DC's `HOST/` principal). An IP address has no service
  principal: the editor warns, and the logon fails with *no service principal HTTP/<address>*.
- **Port 88** (TCP and UDP) from the firewall to the domain controllers (the KDCs), besides the WinRM port.
- **Clocks within 5 minutes**: Kerberos refuses larger differences. Let the firewall use NTP (*System > Settings >
  Date/Time*) and the domain controllers the domain hierarchy (the PDC emulator synchronised with a reliable NTP
  source). *Test domain controllers* shows the clock offset to every domain controller.

**Fall back to NTLM** (off by default): when no Kerberos logon is possible (KDC unreachable, clock skew, no service
principal) the firewall uses NTLM instead and the status shows *NTLM (fallback)*. A wrong password never falls back.
Leave it off to notice such problems; switch it on only if availability matters more.

**NTLM** works with addresses as well and needs no port 88 or clock synchronisation, but does not authenticate the
domain controller (see HTTP above) and is being phased out by Microsoft. Existing settings stay on NTLM until you
change them.

## 4. Windows Firewall on the domain controller: only the firewall may connect

```powershell
New-NetFirewallRule -Name 'FW-Events-WinRM-HTTPS' -DisplayName 'WinRM HTTPS from the firewall (user detection)' `
  -Direction Inbound -Protocol TCP -LocalPort 5986 -RemoteAddress 192.0.2.1,2001:db8::1 -Action Allow -Profile Any
```

Use the firewall's address on the network of the domain controller (IPv4 and, if the DC name resolves to IPv6, the
IPv6 address too).

With **HTTP**, the built-in rule *Windows Remote Management (HTTP-In)* allows port 5985 from every address of the
domain network. Allow only the firewall instead (and restrict or disable the built-in rule if nothing else uses
WinRM on the domain controllers):

```powershell
New-NetFirewallRule -Name 'FW-Events-WinRM-HTTP' -DisplayName 'WinRM HTTP from the firewall (user detection)' `
  -Direction Inbound -Protocol TCP -LocalPort 5985 -RemoteAddress 192.0.2.1,2001:db8::1 -Action Allow -Profile Any
```

## 5. On the firewall

1. **CA**: import the certificate authority that signed the DC certificates in *System > Trust > Authorities*.
2. **User & Authentication > LDAP Servers**: open (or create) the server of your domain with *Server type*
   **Windows Active Directory** (e.g. a domain controller, LDAPS, a read-only bind account). User groups with remote
   entries of this LDAP server (*User Groups*, remote group = the directory group) are what policies use.
3. In its section **Logged-on user detection** switch on **Detect logged-on users**:
   - **Domain controllers to read**: one per row, the names in their WinRM certificates (FQDN). List **every**
     domain controller that authenticates users: each one logs only the logons it handled. Empty: the server of the
     LDAP connection.
   - **Account for reading events**: *Separate account* (recommended) = `EXAMPLE\svc-events` and its password, or
     *Use the bind account* if the LDAP bind account has the two group memberships of step 2.
   - **Authentication**: *Kerberos* (recommended; domain controllers by FQDN, port 88, clocks in sync) or *NTLM*
     (section 3a). *Fall back to NTLM* stays off unless you need it.
   - **Protocol**: *HTTPS* (default) or *HTTP* (section 3). **Port**: empty = 5986 for HTTPS, 5985 for HTTP.
   - **Verify HTTPS certificate** on (HTTPS only); under advanced options *Certificate* = the CA (default: the CA of
     the LDAP connection).
   - Defaults: poll interval 10 s, idle timeout 480 minutes, 8 hours of logon history on the first read (advanced).
     Add your terminal servers / Citrix hosts to **Multi-user hosts**: several users are logged on there at once, so
     they are never mapped to one user.
   - Users signed in **on a domain controller itself** (console, remote desktop session on the DC; their logon
     events carry 127.0.0.1, ::1 or no address) are mapped to that domain controller's own addresses (every A / AAAA
     record of the name in *Domain controllers to read*, resolved by the firewall). The DC's own network logons (LDAP
     binds, the reading account's WinRM sessions) and the ignored accounts are never mapped. If several people use
     the DC at once, list its address under **Multi-user hosts**.
   - **Remote desktop to a domain controller**: a remote desktop session (logon type 10) or the unlock of one
     (type 7) runs *on* the domain controller, so the user is mapped to the DC's addresses, never to the address of
     the remote desktop client (which may be a public address behind a port forward).
   - **Only internal addresses are mapped**: addresses in the networks behind the firewall's non-WAN interfaces
     (connected networks, static and VPN routes, IPsec dial-up pools and the remote networks of policy-based IPsec
     tunnels). The WAN interfaces are those with the WAN role (*Network > Interfaces*), else interfaces with a
     gateway, a dynamic (DHCP / PPP) address, an upstream gateway or a default route. A logon from any other
     address, e.g. the network logon of a remote desktop client on the internet, is logged
     (*user logon ... not mapped: not in the internal networks of the firewall*) and never becomes a user identity.
   - **Remote desktop to member servers / terminal servers**: their logon events (type 10) are in the server's own
     log, not in the domain controllers' logs. List such servers under **Member servers** (section 6) so their own
     log is read; otherwise the domain controller only sees the server request the user's ticket and the user is
     mapped to the server's address as from a workstation (list them under **Multi-user hosts** then).
4. **Test domain controllers and member servers**: logs on to every listed domain controller and member server over WinRM and reads the newest events
   (with the values of the editor, before saving). Save: the *Domain controller status* table shows every domain
   controller (connection used, e.g. *HTTPS 5986 · Kerberos*, Connected / Error, last event, events per minute, last error); the LDAP server list shows
   *User detection: On (n/n domain controllers read)*.
5. **Firewall User Monitor**: detected users appear with source *Windows logon*, method *DC event log* (with the
   domain controller), and their user groups. All addresses of one computer (IPv4, IPv6, temporary IPv6 addresses)
   are one row: the firewall stores the MAC address (ARP / NDP) with every mapped address, so the row stays together
   after a temporary address left the neighbour table.
6. **Firewall Policy**: select users or user groups in the *Source* (tab *User*): the policy then matches only
   addresses on which one of them is logged on. Addresses without a known user do not match the policy and continue
   to the next policies.

Several LDAP servers may have detection on (e.g. one per domain). When two of them list the same domain controller it
is read once, by the first server (by name); the other one shows it as *Read by <server>*.

## 6. Member servers and the workstation check

The domain controllers only see the *domain* side of a logon: who asked for a Kerberos ticket from which address.
Two cases need the view of the computer itself; both read that computer's own Security log over WinRM, with the
same account, protocol, port and authentication as the domain controllers (nothing is installed, no administrator
rights; session listings such as `quser` or `Win32_LoggedOnUser` are not used, they need administrator rights).

**Member servers** (one host name, address or address object per row): terminal servers, jump hosts and other
servers people sign in to with remote desktop or at the console. The firewall reads their interactive sessions
(4624 types 2 / 7 / 10 / 11, logoff 4634 / 4647, start-up 4608) like a domain controller's log:

- one user signed in: that user is mapped to the server's addresses (method *Server event log*);
- several users signed in at once: one *(multiple users)* row without groups, so policies with users never match;
- nobody signed in any more: the mapping is removed.

While a member server is read, logons seen on the domain controllers never map its addresses. Member servers appear
in the *Server status* table.

**Workstation check** (off by default) with **Check interval** (default 5 minutes) and **Unverified mappings**
(*Keep* / *Drop*): before a user is mapped to a computer's address from the domain controllers' events, the firewall
asks that computer who is signed in there (its interactive logons in its own Security log), and asks again every
check interval. Until then the mapping is *checking* and not used by policies.

- The user is signed in there: *verified*.
- Other users are signed in there: the mapping is removed and the address goes to that user (or *(multiple users)*).
  Example: alice works on PC-A and an administrator types his credentials into a remote desktop prompt there; the
  domain controller sees a ticket for the administrator from PC-A, the check finds alice, PC-A stays alice.
- The computer cannot be asked (no WinRM, missing rights, no name for Kerberos, not Windows) or its log holds no
  interactive sign-in of the last 7 days: *unverified* with the reason (Firewall User Monitor, hover the method),
  kept as before (*Keep*) or not mapped (*Drop*).

The firewall needs the computer's name for Kerberos and certificates: a listed domain controller / member server by
its name, else the reverse DNS name in the AD domain, else `<name>.<AD domain>` (from reverse DNS or the computer's
NetBIOS name in the logon events) when it resolves to the address. Without a name use NTLM (*Fall back to NTLM*).

What the member servers and the checked computers need (e.g. by group policy for the computers' OU):

- **Audit policy**: *Logon/Logoff > Audit Logon* and *Audit Logoff* = Success (default on current Windows).
- **WinRM**: a listener for the protocol and port of the LDAP server's detection (HTTP 5985 is created by
  `Enable-PSRemoting` / the GPO *Allow remote server management through WinRM*; HTTPS needs a certificate for the
  computer's name), and the RootSDDL entry for *Remote Management Users* (section 2).
- **The account in the local groups** *Event Log Readers* and *Remote Management Users* of every such computer
  (domain groups apply to domain controllers only): GPO *Computer Configuration > Preferences > Control Panel
  Settings > Local Users and Groups* (Update, add the account) or *Restricted Groups*.
- **Windows Firewall**: the WinRM port from the firewall's address only.

The *Server status* table shows the workstation check counters (checks, verified, unverified, corrected, removed) and
the last computer that could not be asked with the reason, e.g. *access denied for svc-events: ... add the account
to "Remote Management Users" and "Event Log Readers" on host pc-a.example.com ...*.

Limits: a session whose sign-in is older than the 500 newest interactive events / 7 days and that was never
unlocked since is not seen (the mapping stays *unverified* rather than being removed). Computers that are not
Windows (Linux, macOS with Kerberos) are always *unverified*: use *Keep* if they should still be identified.

## Testing

On the domain controller, check that a user logon is logged (replace the name):

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4768,4624} -MaxEvents 20 |
  Where-Object { $_.Message -match 'jdoe' } | Select-Object TimeCreated, Id
```

Check the account's access from another Windows machine (it should list the newest Security event):

```powershell
$c = Get-Credential EXAMPLE\svc-events
Invoke-Command -ComputerName dc1.example.com -UseSSL -Credential $c -ScriptBlock { wevtutil qe Security /c:1 /rd:true /f:text }
# HTTP: the same without -UseSSL (port 5985)
```

Then log on to a domain computer as a test user: within a few seconds the user appears in the Firewall User Monitor.

## Troubleshooting

| Domain controller status (LDAP server editor) | Cause |
|---|---|
| access denied for *account*: password, or not in Remote Management Users / WinRM permissions | wrong password, account not in Remote Management Users, or RootSDDL without that group (step 2). With *Use the bind account* this is the LDAP bind account: it needs the same two group memberships |
| access denied for *account* reading the Security log | account not in Event Log Readers (step 2); new memberships apply to new logons |
| no WinRM answer for this protocol | *Protocol* and *Port* do not match (HTTPS 5986, HTTP 5985) |
| certificate verification failed | the CA is not selected / imported, or *Server IP/Name* is not the name in the certificate |
| connection timed out / failed | Windows Firewall rule (step 4), listener missing (`winrm enumerate winrm/config/listener`), wrong protocol or port |
| the domain controller refused the encrypted HTTP connection | HTTP listener missing or disabled by policy, or HTTPS required: use HTTPS (section 3) |
| Access is denied (from wevtutil) | account not in Event Log Readers (log off sessions / wait for the group membership to apply) |
| Kerberos: clock skew, the firewall's clock is ahead of / behind the domain controller's by *n* s | clocks more than 5 minutes apart: NTP on the firewall (*System > Settings > Date/Time*) and on the domain controllers |
| Kerberos: no KDC of *REALM* reachable | port 88 (TCP/UDP) to the domain controllers blocked, or their names do not resolve on the firewall |
| Kerberos: account *name@REALM* unknown to the KDC | wrong username, or the realm (from the base DN of the LDAP server) is not the account's domain |
| Kerberos: pre-authentication of *name@REALM* failed: wrong password | wrong password (also check that the account is not locked out) |
| Kerberos: account *name@REALM* is disabled or locked out | enable / unlock the account |
| Kerberos needs the domain controller's name: no service principal HTTP/*address* | the domain controller is listed by IP address: enter its FQDN |
| Kerberos: no service principal HTTP/*name* in the directory | an alias (CNAME) or a name the DC is not registered under: use its FQDN, or register the SPN (`setspn -S HTTP/alias DCNAME`) |
| access denied for *account* (Kerberos logon done) | Kerberos worked, WinRM refused the account: Remote Management Users / RootSDDL (step 2) |
| connected, but users do not appear | audit policy (step 1), the user's account matches an ignore pattern, the client address is ignored or a multi-user host, or it is not in the firewall's internal networks (log: *not in the internal networks*) |
| Firewall User Monitor: *unverified* (workstation check) | the computer could not be asked: hover the method for the reason (WinRM not reachable, access denied: local group memberships of the account on that computer, no host name for Kerberos) |
| Firewall User Monitor: *checking* for long | many new mappings: the checks run at most 15 s per round; computers that do not answer take up to 3 s (port closed) or 15 s each |
| user not mapped, log *not signed in there* | the workstation check found other users signed in on that computer: the user only typed credentials there (remote desktop prompt, *Run as*) |
