HTTP Server Plugin for [Everything 1.5](https://www.voidtools.com/forum/viewtopic.php?f=12&t=9787)

Allow users to search and access your files from a webbrowser.

[Download](#download)<br/>
[Build on Windows](#build-on-windows)<br/>
[Install Guide](#Plug-in-Installation)<br/>
[Setup Guide](#Plug-in-Setup)<br/>
[Start a HTTP Server](#Start-a-HTTP-server)<br/>
[View a HTTP server](#View-a-HTTP-server)<br/>
[Set a username and password](#Set-a-username-and-password)<br/>
[IP whitelist and TOTP](#ip-whitelist-and-totp)<br/>
[Disable file downloading](#Disable-file-downloading)<br/>
[URL query string](#URL-query-string)<br/>
[Change the default HTTP files](#Change-the-default-HTTP-files)<br/>
[Change the default HTTP server page](#Change-the-default-HTTP-server-page)<br/>
[Custom strings](#Custom-strings)<br/>
[Security](#Security)<br/>
[Troubleshooting](#Troubleshooting)<br/>
[Range request](#Range-request)<br/>
[See also](#See-also)<br/>
<br/><br/><br/>



Download
--------
https://github.com/voidtools/http_server/releases

[Everything 1.5 Plugins - HTTP Server](https://www.voidtools.com/forum/viewtopic.php?p=35401#http)
<br/><br/><br/>



Build on Windows
----------------

Install the **Desktop development with C++** workload in Visual Studio 2019 or
2022 and Windows SDK **10.0.19041.0 or later**. The supported plugin project
is `vs2019/http_server.vcxproj`. It uses the selected Visual Studio
installation's default C++ toolset and the latest installed Windows 10 or 11
SDK. The VS2005 project predates these SDK requirements.

From an **x64 Native Tools Command Prompt** at the repository root, run:

```bat
msbuild vs2019\http_server.vcxproj /m /p:Configuration=Release /p:Platform=x64
```

The DLL is written to `vs2019\x64\Release\http_server64.dll`.
The **Windows x64** GitHub Actions workflow loads the built DLL and checks its
plugin entry point, initialization and teardown on Windows Server 2022. It
also runs tests for authentication, HTTP requests, the settings page, DPAPI
storage and cross-process replay protection.
Successful runs publish the DLL as the **everything-http-server-x64** workflow
artifact.

Everything HTTP Server Options:

![image](https://github.com/user-attachments/assets/c41251d7-76ca-4df3-8dfb-2019f48a25a0)
<br/><br/><br/>



An example of the Everything HTTP Server viewed from a web browser:

![image](https://github.com/user-attachments/assets/ecb63c87-0150-40c2-aa60-8e2331e241da)
<br/><br/><br/>



Plug-in Installation
--------------------

To install a plug-in:

*   [Download a plug-in installer](#Download).
*   **Run** the plug-in installer.
*   Click **Add**.

\-or-  
  
To manually install a plug-in:

*   [Download a plug-in zip](#Download) and extract the plug-in dll to your Desktop.
*   Move the extracted plug-in dll to C:\\Program Files\\Everything\\plugins  
    where C:\\Program Files\\Everything is your Everything installation folder.
*   In **Everything**, from the **File** menu, click **Exit**.
*   **Restart Everything**.
<br/><br/><br/>



Plug-in Setup  
-------------

To manage your plug-ins:

*   In **Everything**, from the **Tools** menu, click **Options**.
*   Click the **Plug-ins** tab on the left.
<br/><br/><br/>



Start a HTTP server
-------------------

To start a HTTP server:

*   In **_Everything_**, From the **Tools** menu, click **Options**.
*   Click the **HTTP Server** tab.
*   Check **Enable HTTP server**.
*   Click **OK**.
<br/><br/><br/>



View a HTTP server
------------------

Start the HTTP server and open http://ComputerName in your web browser.<br/>
Where ComputerName is the name of the computer running the HTTP server.
<br/><br/><br/>



Set a username and password
---------------------------

Changing the username and password will take effect immediately.

To change the HTTP server username and password

*   In **Everything**, from the **Tools** menu, click **Options**
*   Click the **HTTP server** tab.
*   Type in a new **username** and **password**.
*   Click **OK**
<br/><br/><br/>  



IP whitelist and TOTP
---------------------

In **Tools → Options → HTTP Server**, enter trusted clients in **IP whitelist**.
Separate entries with commas, semicolons or whitespace. With a username and
password configured, matching TCP peers can access the server without signing
in. Other peers must authenticate. The plugin uses the actual connection
address. Behind a reverse proxy, all proxied requests may arrive from the same
address, so leave the proxy address out of the whitelist if its users should
authenticate individually.

| Entry | Matches |
| --- | --- |
| `192.0.2.5` or `2001:db8::5` | One address |
| `192.0.2.0/24` or `2001:db8::/32` | A CIDR network |
| `fe80::5%12` or `fe80::%12/64` | A link-local IPv6 address or network on interface 12 |
| `192.0.2.[1,5,100-254]/24` | Only `192.0.2.1`, `192.0.2.5` and `192.0.2.100` through `192.0.2.254` |

IPv4 bracket groups can contain individual numbers and inclusive ranges from
0 to 255, with no spaces inside the group. A CIDR suffix masks the fixed
octets. Bracketed octets must match the listed values even in host bits.
Without a suffix, all fixed octets must match exactly.

Link-local IPv6 clients require a link-local rule with the numeric Windows
interface index after `%`. Use `Get-NetIPInterface -AddressFamily IPv6` in
PowerShell to find it. Native IPv4 and IPv4-mapped IPv6 clients share the same
rules. For example, `::ffff:192.0.2.0/120` is equivalent to `192.0.2.0/24`.
A broad IPv6 rule such as `::/0` applies only to native, unscoped IPv6.

To enable TOTP on Windows 10 or later:

1. Set the HTTP server username. Both password and TOTP logins use HTTP Basic,
   so choose a username without a colon. Create a Base32 secret of at least 16 decoded
   bytes and enter the same secret in your authenticator and in the masked
   field next to **Use TOTP**. Configure the authenticator for SHA-1, six digits
   and a 30-second period.
2. Check **Use TOTP**, enter a current six-digit code in **Verify code**, and
   apply. The same verification is required when replacing the secret. While
   TOTP is enabled the password field is disabled. To switch a running server
   back to password authentication, supply or retain a nonempty password.
   With the password empty, choose **Yes** to clear the username and allow
   anonymous access from every reachable IP, including outside the whitelist.
   **No** keeps the current authentication settings.
3. Outside the whitelist, enter the username and a current authenticator code
   in the browser's Basic login prompt. Each successful login consumes a time
   step. The server accepts one adjacent step on either side for clock skew.
   Enrollment also consumes its verification code. Use the next code for the
   first browser login. On upgrade from a version without a saved replay
   record, an existing key can take up to one minute to accept a fresh code.
4. Keep cookies enabled. A successful login starts a ten-minute session bound
   to the connecting IP. For scripted requests, retain and resend the cookie as
   issued. Each running plugin instance chooses its own cookie name. Stopping
   the server or applying authentication changes ends active sessions.

The server limits failed TOTP logins to five per source per minute. Failed
credentials for the configured username also count toward the account limit
of thirty per minute. A throttled request receives HTTP 429. Existing sessions
can continue using their cookies. A failure to unlock the key or run the
Windows cryptographic provider returns HTTP 503 and preserves the login quota.

Windows DPAPI protects the saved secret for the current Windows user.
The plugin encrypts older plaintext keys during migration. If Windows cannot
protect the key, the settings page displays a warning and the next save writes
only a recovery marker. Restore access to the Windows profile and save again
while Everything is still open. After closing Everything, re-enroll the key
from a trusted copy or set up a new one. You can still remove trusted IPs and
disable downloads while a key is unavailable.

Each verified key has a replay record in that user's registry, shared across
plugin instances and retained across restarts. Equivalent HMAC keys share one
record. When upgrading instances that share a key, stop all of them before
installing the new version so it can import their previous records.
If the system clock moves backwards, new
logins can receive HTTP 503. Correct the clock, or, after synchronizing the
server and authenticator clocks, enroll a new secret using **Verify code**
and apply. Re-enrollment revokes active sessions. Moving encrypted settings
to another Windows account requires enrolling a secret for that account.
Applying **Restore Defaults** also erases a stored secret that cannot be
decrypted by the current account.

For HTTPS deployments, enable **Always use Secure session cookies (HTTPS)**
to enforce the cookie flag independently of proxy headers. The plugin also
marks the cookie `Secure` when the TLS terminator sets
`X-Forwarded-Proto: https`. All session cookies are host-only and use `HttpOnly` and
`SameSite=Strict`. Browsers share host cookies across ports. Give services in
different trust domains separate hostnames. Protected downloads, including
range responses, use `Cache-Control: private, no-store`.


Disable file downloading
------------------------

You can disable file downloading and allow clients to list results only.

To disable HTTP file downloading:

*   In **Everything**, from the **Tools** menu, click **Options**
*   Click the **HTTP server** tab.
*   Uncheck **Allow file download**.
*   Click **OK**
<br/><br/><br/>   



URL query string
----------------

Syntax:

http://localhost/?s=&o=0&c=32&j=0&i=0&w=0&p=0&r=0&m=0&path_column=0&size_column=0&date_modified_column=0&sort=name&ascending=1

key=value pairs can be omitted if not required.
 
### Keys:
<dl>
<dt id="s"><p><i>s</i></p></dt>
<dt id="q"><p><i>q</i></p></dt>
<dt id="search"><p><i>search</i></p></dt>
<dd><p>search text</p>
</dd>
<dt id="o"><p><i>o</i></p></dt>
<dt id="offset"><p><i>offset</i></p></dt>
<dd><p>display results from the nth result</p>
</dd>
<dt id="c"><p><i>c</i></p></dt>
<dt id="count"><p><i>count</i></p></dt>
<dd><p>return no more than value results</p>
</dd>
<dt id="j"><p><i>j</i></p></dt>
<dt id="json"><p><i>json</i></p></dt>
<dd><p>return results as a JSON object if value is nonzero</p>
</dd>
<dt id="i"><p><i>i</i></p></dt>
<dt id="case"><p><i>case</i></p></dt>
<dd><p>match case if value is nonzero</p>
</dd>
<dt id="w"><p><i>w</i></p></dt>
<dt id="wholeword"><p><i>wholeword</i></p></dt>
<dd><p>search whole words if value is nonzero</p>
</dd>
<dt id="p"><p><i>p</i></p></dt>
<dt id="path"><p><i>path</i></p></dt>
<dd><p>search whole paths if value is nonzero</p>
</dd>
<dt id="r"><p><i>r</i></p></dt>
<dt id="regex"><p><i>regex</i></p></dt>
<dd><p>perform a regex search if value is nonzero</p>
</dd>
<dt id="m"><p><i>m</i></p></dt>
<dt id="diacritics"><p><i>diacritics</i></p></dt>
<dd><p>match diacritics if value is nonzero</p>
</dd>
<dt id="path_column"><p><i>path_column</i></p></dt>
<dd><p>list the result's path in the json object if value is nonzero</p>
</dd>
<dt id="size_column"><p><i>size_column</i></p></dt>
<dd><p>list the result's size in the json object if value is nonzero</p>
</dd>
<dt id="date_modified_column"><p><i>date_modified_column</i></p></dt>
<dd><p>list the result's modified date in the json object if value is nonzero</p>
</dd>
<dt id="sort"><p><i>sort</i></p></dt>
<dd><p>where value can be one of the following:</p>
<table>
<tr><th class="wikinowrap">Sort name</th><th class="wikinowrap">Description</th></tr>
<tr><td class="wikinowrap">name</td><td>Sort by Name.</td></tr>
<tr><td class="wikinowrap">path</td><td>Sort by Path.</td></tr>
<tr><td class="wikinowrap">date_modified </td><td>Sort by Date Modified.</td></tr>
<tr><td class="wikinowrap">size</td><td>Sort by Size.</td></tr>
</table>
<br/>
</dd>
<dt id="ascending"><p><i>ascending</i></p></dt>
<dd><p>sort by ascending order if value is nonzero</p>
</dd>
</dl>
<br/><br/><br/>
  

Default html query strings values:

<table>
<tr><th>Key</th><th>Value</th></tr>
<tr><td>search</td><td></td></tr>
<tr><td>offset</td><td>0</td></tr>
<tr><td>count</td><td>32</td></tr>
<tr><td>json</td><td>0</td></tr>
<tr><td>case</td><td>0</td></tr>
<tr><td>wholeword</td><td>0</td></tr>
<tr><td>path</td><td>0</td></tr>
<tr><td>regex</td><td>0</td></tr>
<tr><td>diacritics</td><td>0</td></tr>
<tr><td>sort</td><td>name</td></tr>
<tr><td>ascending</td><td>1</td></tr>
</table>
<br/><br/><br/> 



Default JSON object query strings values:
<table>
<tr><th>Key</th><th>Value</th></tr>
<tr><td>search</td><td></td></tr>
<tr><td>offset</td><td>0</td></tr>
<tr><td>count</td><td>4294967295</td></tr>
<tr><td>json</td><td>1</td></tr>
<tr><td>case</td><td>0</td></tr>
<tr><td>wholeword</td><td>0</td></tr>
<tr><td>path</td><td>0</td></tr>
<tr><td>regex</td><td>0</td></tr>
<tr><td>diacritics</td><td>0</td></tr>
<tr><td>path_column</td><td>0</td></tr>
<tr><td>size_column</td><td>0</td></tr>
<tr><td>date_modified_column</td><td>0</td></tr>
<tr><td>date_created_column</td><td>0</td></tr>
<tr><td>attributes_column</td><td>0</td></tr>
<tr><td>sort</td><td>name</td></tr>
<tr><td>ascending</td><td>1</td></tr>
</table>
<br/><br/><br/> 

  

For example, search for ABC AND 123, from the starting offset of 0, displaying only the first 100 results, sorted by size descending:

http://localhost/?search=ABC+123&offset=0&count=100&sort=size&ascending=0
<br/><br/><br/> 
  

Change the default HTTP files
-----------------------------

To customize the layout of the server, the icon, folder image, file image, everything logo, sort up image, sort down image and up one folder image:

*   Create the folder</br> 
    HTTP Server<br/>
    in:<br/>
    %APPDATA%\\Everything<br/>
    If [Store settings and data in %APPDATA%\\Everything](https://www.voidtools.com/support/everything/options#store_settings_and_data_in_appdata_everything) is disabled, the HTTP Server folder must be created in the same location as your Everything.exe.</br>
*   In **_Everything_**, from the **Tools** menu, click **Start HTTP Server**.
*   Download the following files to your HTTP Server folder:
*   [Everything-HTTP.Server.Files.zip](https://www.voidtools.com/Everything-HTTP.Server.Files.zip)
*   Edit these files in the HTTP Server folder in your "_Everything_" installation folder.
*   Everything will load these files instead of the embedded HTTP server files.
*   Hold Shift and press the reload button to force your browser to refresh.
<br/><br/><br/>   



Change the default HTTP server page
-----------------------------------

To change the default HTTP server page:

*   In **_Everything_**, from the **Tools** menu, click **Options**.
*   Click the **HTTP Server** tab.
*   Set the **Default page** to your custom page.
<br/><br/><br/>     



Custom strings
--------------

To customize the builtin HTTP server strings:

*   Download the HTTP server strings template: [http\_server\_strings.zip](https://www.voidtools.com/http_server_strings.zip)
*   Extract the http\_server\_strings.ini file to: %APPDATA%\\Everything\\HTTP server
*   Make any changes to your http\_server\_strings.ini
*   In Everything, type in the following search and press ENTER:</br>
    /http\_server\_strings=C:\\Users\\<user>\\AppData\\Roaming\\Everything\\HTTP Server\\http\_server\_strings.ini<br/>
    where <user> is your username.</br>
*   Restart the HTTP Server:
    *   In **_Everything_**, from the **Tools** menu, click **Options**.
    *   Click the **HTTP Server** tab.
    *   Uncheck **Enable HTTP Server**.
    *   Click **Apply**.
    *   Check **Enable HTTP Server**.
    *   Click **OK**.
<br/><br/><br/>     



Security
--------

Every file and folder indexed by Everything can be searched and downloaded via the web server.

To disable file downloading:

*   In **_Everything_**, from the **Tools** menu, click **Options**.
*   Click the **HTTP Server** tab.
*   Uncheck **allow file download**.
<br/><br/><br/>    

  

Troubleshooting
---------------

How do I fix the Unable to start HTTP server: bind failed 10048 error?

There is already another service running on port 80.

Please try changing the Everything HTTP server port to another port.

To change the HTTP server port:

*   In **Everything**, from the **Tools** menu, click **Options**
*   Click the **HTTP server** tab.
*   Change **Listen on port** to a new port, for example 8080.
*   Click **OK**
<br/><br/><br/> 

  

Please make sure to specify this port when connecting to the web server with your web browser, for example:

http://localhost:8080
<br/><br/><br/> 

  

Range request
-------------

The Everything HTTP Server supports range requests for streaming support.
<br/><br/><br/> 
  

See also
--------

*   [Multiple Instances](https://www.voidtools.com/support/everything/multiple_instances)
*   [HTTP Server Everything.ini options](https://www.voidtools.com/support/everything/ini#http)
*   [HTTP Server options](https://www.voidtools.com/support/everything/options#http_server)
*   https://www.voidtools.com/support/everything/http/
*   [Everything Client Service](https://www.voidtools.com/forum/viewtopic.php?t=1982)
*   [Everything Wall](https://www.voidtools.com/forum/viewtopic.php?p=27860#p27860)
*   [Everything 1.5 Plugins - HTTP Server](https://www.voidtools.com/forum/viewtopic.php?p=35401#http)
*   [Everything 1.5 Plugin SDK](https://www.voidtools.com/forum/viewtopic.php?t=16535)


