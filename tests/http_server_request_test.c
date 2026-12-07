/* x64 Visual Studio developer prompt from the repository root:
 * cl /nologo /TC tests\http_server_request_test.c /link user32.lib advapi32.lib && http_server_request_test.exe
 * The test feeds in-memory HTTP/1.0 requests through the plugin receive callback.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0501
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static WCHAR test_replay_registry[128];
#define HTTP_SERVER_TOTP_REPLAY_REGISTRY_PATH test_replay_registry

static ULONGLONG test_seconds = 300;
static void test_file_time(FILETIME *time)
{
	ULARGE_INTEGER ticks;
	ticks.QuadPart = 116444736000000000ULL + test_seconds * 10000000ULL;
	time->dwLowDateTime = ticks.LowPart;
	time->dwHighDateTime = ticks.HighPart;
}

/* Hold a real registry flush so we can exercise disconnects and policy changes
 * while a durable claim is in progress. Never allow this call on the UI thread. */
static DWORD ui_thread;
static HANDLE flush_started;
static HANDLE finish_flush;
static LSTATUS WINAPI test_flush_key(HKEY key)
{
	if (GetCurrentThreadId() == ui_thread) return ERROR_INVALID_THREAD_ID;
	if (flush_started)
	{
		SetEvent(flush_started);
		if (WaitForSingleObject(finish_flush,5000) != WAIT_OBJECT_0) return ERROR_TIMEOUT;
	}
	return RegFlushKey(key);
}

#define RegFlushKey test_flush_key
#define GetSystemTimeAsFileTime test_file_time
#include "../src/http_server.c"
#undef GetSystemTimeAsFileTime
#undef RegFlushKey

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr,"Line %d: %s\n",__LINE__,#expr); exit(1); } } while (0)
typedef everything_plugin_utf8_buf_t buffer_t;
typedef everything_plugin_utf8_t utf8;
static const char *input;
static char response[4096];
static http_server_t server;
static size_t sent_bytes;
static int send_blocked;
static int write_closed;

static int WINAPI send_bytes(EVERYTHING_PLUGIN_OS_WINSOCK_SOCKET socket,const void *data,uintptr_t size)
{
	size_t count = size > 61 ? 61 : size;
	(void)socket;
	if (send_blocked)
	{
		send_blocked = 0;
		return SOCKET_ERROR;
	}
	CHECK(sent_bytes + count < sizeof(response));
	memcpy(response+sent_bytes,data,count);
	sent_bytes += count;
	return (int)count;
}

static int WINAPI finish_send(EVERYTHING_PLUGIN_OS_WINSOCK_SOCKET socket,int how)
{
	(void)socket;
	CHECK(how == EVERYTHING_PLUGIN_OS_WINSOCK_SD_SEND);
	write_closed = 1;
	return 0;
}

static int WINAPI receive_bytes(EVERYTHING_PLUGIN_OS_WINSOCK_SOCKET socket,void *out,uintptr_t size)
{
	size_t n = strlen(input);
	(void)socket;
	if (!n) return SOCKET_ERROR;
	if (n > size) n = size;
	if (n > 97) n = 97;
	memcpy(out,input,n);
	input += n;
	return (int)n;
}

static int WINAPI would_block(void) { return WSAEWOULDBLOCK; }
static void WINAPI buf_init(buffer_t *b) { b->buf=b->stack; b->len=0; b->stack[0]=0; b->size=sizeof(b->stack); }
static void WINAPI buf_noop(buffer_t *b) { (void)b; }
static void WINAPI buf_vprintf(buffer_t *b,const utf8 *format,va_list args)
{
	int n = vsnprintf((char *)b->buf,b->size,(const char *)format,args);
	CHECK(n >= 0 && (unsigned int)n < b->size);
	b->len = n;
}
static void WINAPI buf_printf(buffer_t *b,const utf8 *format,...)
{
	va_list args;
	va_start(args,format);
	buf_vprintf(b,format,args);
	va_end(args);
}
static void WINAPI buf_copy(buffer_t *b,const utf8 *s)
{
	b->len=strlen((const char *)s);
	CHECK(b->len<b->size);
	memcpy(b->buf,s,b->len+1);
}
static void WINAPI set_path(const utf8 *s,buffer_t *b) { buf_copy(b,s); }
static void WINAPI join_path(buffer_t *b,const utf8 *base,const utf8 *name) { (void)base; buf_copy(b,name); }
static HANDLE WINAPI no_file(const utf8 *name) { (void)name; return INVALID_HANDLE_VALUE; }
static utf8 *WINAPI skip_ws(const utf8 *s) { return (utf8 *)(s+strspn((const char *)s," \t")); }
static utf8 *WINAPI replace_string(utf8 *old,const utf8 *s) { free(old); return (utf8 *)_strdup((const char *)s); }
static int WINAPI compare_ascii(const utf8 *a,const utf8 *b) { return _stricmp((const char *)a,(const char *)b); }
static uintptr_t WINAPI length_bytes(const utf8 *s) { return strlen((const char *)s); }
static void WINAPI copy_bytes(void *d,const void *s,uintptr_t n) { memcpy(d,s,n); }
static const utf8 * WINAPI label(int id) { (void)id; return (const utf8 *)"Everything"; }

static void setup(void)
{
	WNDCLASSW window_class = {0};
	ui_thread = GetCurrentThreadId();
	window_class.lpfnWndProc = http_server_window_proc;
	window_class.hInstance = GetModuleHandleW(NULL);
	window_class.lpszClassName = L"EverythingHttpRequestTest";
	CHECK(RegisterClassW(&window_class));
	_http_server=&server;
	server.hwnd = CreateWindowExW(0,window_class.lpszClassName,L"",0,0,0,0,0,HWND_MESSAGE,NULL,window_class.hInstance,NULL);
	CHECK(server.hwnd);
	memcpy(server.strings,http_server_strings,sizeof(server.strings));
	http_server_logging_enabled=0;
	http_server_header=http_server_home=http_server_default_page=http_server_ip_whitelist=(utf8 *)"";
	http_server_username=(utf8 *)"alice";
	http_server_password=(utf8 *)"saved";
	http_server_totp_secret=(utf8 *)"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
	http_server_totp_enabled=1;
	everything_plugin_network_recv=receive_bytes;
	everything_plugin_network_send=send_bytes;
	everything_plugin_os_winsock_shutdown=finish_send;
	everything_plugin_os_winsock_WSAGetLastError=would_block;
	everything_plugin_mem_alloc=malloc;
	everything_plugin_mem_free=free;
	everything_plugin_os_copy_memory=copy_bytes;
	everything_plugin_utf8_buf_init=buf_init;
	everything_plugin_utf8_buf_kill=buf_noop;
	everything_plugin_utf8_buf_vprintf=buf_vprintf;
	everything_plugin_utf8_buf_printf=buf_printf;
	everything_plugin_utf8_buf_copy_utf8_string=buf_copy;
	everything_plugin_utf8_buf_escape_html=buf_copy;
	everything_plugin_utf8_string_compare_nocase_s_sla=compare_ascii;
	everything_plugin_utf8_string_get_length_in_bytes=length_bytes;
	everything_plugin_utf8_string_skip_ascii_ws=skip_ws;
	everything_plugin_utf8_string_realloc_utf8_string=replace_string;
	everything_plugin_localization_get_string=label;
	everything_plugin_utf8_buf_path_canonicalize=buf_noop;
	everything_plugin_os_get_app_data_path_cat_filename=set_path;
	everything_plugin_utf8_string_get_win32_file_namespace=set_path;
	everything_plugin_utf8_buf_path_cat_filename=join_path;
	everything_plugin_os_open_file=no_file;
	http_server_auth_init();
	http_server_sessions_reset();
	test_seconds=1111111109;
}

static void collect_response(http_server_client_t *client,const char *status)
{
	sent_bytes = 0;
	write_closed = 0;
	send_blocked = 1;
	client->data_file = INVALID_HANDLE_VALUE;
	CHECK(http_server_client_update_send(client));
	CHECK(!sent_bytes && client->send_remaining && !write_closed);
	CHECK(http_server_client_update_send(client));
	CHECK(!client->send_chunk_start);
	CHECK(!client->send_shutdown || write_closed);
	response[sent_bytes] = 0;
	CHECK(!strncmp(response,status,strlen(status)));
}

static void start_request(http_server_client_t *client,unsigned int host,const char *headers)
{
	SOCKADDR_IN *peer = (SOCKADDR_IN *)&client->peer;
	char address[16];
	client->data_file = INVALID_HANDLE_VALUE;
	client->socket_handle = EVERYTHING_PLUGIN_OS_WINSOCK_INVALID_SOCKET;
	snprintf(address,sizeof(address),"192.0.2.%u",host);
	peer->sin_family = AF_INET;
	CHECK(http_server_inet_pton(AF_INET,address,&peer->sin_addr) == 1);
	input = "GET /file.gif HTTP/1.0\r\n";
	CHECK(http_server_client_update_recv(client));
	CHECK(!client->got_header);
	input = headers;
	CHECK(http_server_client_update_recv(client));
	CHECK(client->got_header && !client->authorization && !client->header_buffer);
	CHECK(!client->session_cookie[0] && !client->new_session_cookie[0]);
}

static void finish_auth_jobs(void)
{
	DWORD started = GetTickCount();
	while (server.auth_timer)
	{
		MSG message;
		if (PeekMessageW(&message,server.hwnd,WM_TIMER,WM_TIMER,PM_REMOVE)) DispatchMessageW(&message);
		else Sleep(1);
		CHECK(GetTickCount()-started < 7000);
	}
}

static void request_from(unsigned int host,const char *headers,const char *status)
{
	http_server_client_t client = {0};
	start_request(&client,host,headers);
	if (!client.send_chunk_start)
	{
		CHECK(server.auth_timer);
		finish_auth_jobs();
	}
	collect_response(&client,status);
	free(client.get);
}

static void request(const char *headers,const char *status)
{
	request_from(5,headers,status);
}

static void test_deferred_claims(void)
{
	const char *valid = "Authorization: Basic YWxpY2U6MDA1OTI0\r\n\r\n";
	http_server_client_t *clients[HTTP_SERVER_AUTH_JOBS];
	http_server_bcrypt_hash_t hash = http_server_bcrypt_hash;
	size_t i;

	test_seconds = 1234567890;
	http_server_bcrypt_hash = NULL;
	request(valid,"HTTP/1.0 503 ");
	CHECK(!http_server_account_limit.failures);
	http_server_bcrypt_hash = hash;

	flush_started = CreateEventW(NULL,TRUE,FALSE,NULL);
	finish_flush = CreateEventW(NULL,TRUE,FALSE,NULL);
	CHECK(flush_started && finish_flush);
	for (i=0; i<HTTP_SERVER_AUTH_JOBS; i++)
	{
		clients[i] = calloc(1,sizeof(*clients[i]));
		CHECK(clients[i]);
		start_request(clients[i],5,valid);
		CHECK(!clients[i]->send_chunk_start && !clients[i]->send_shutdown);
	}
	CHECK(WaitForSingleObject(flush_started,2000) == WAIT_OBJECT_0);
	request(valid,"HTTP/1.0 503 ");
	CHECK(!http_server_account_limit.failures);
	/* A disconnected client can be freed immediately, even mid-flush. */
	http_server_client_destroy(clients[0]);
	http_server_sessions_reset();
	SetEvent(finish_flush);
	finish_auth_jobs();
	for (i=1; i<HTTP_SERVER_AUTH_JOBS; i++)
	{
		collect_response(clients[i],"HTTP/1.0 401 ");
		CHECK(!strstr(response,"Set-Cookie:"));
		http_server_client_destroy(clients[i]);
	}
	CHECK(!http_server_account_limit.failures);
	for (i=0; i<sizeof(http_server_sessions)/sizeof(http_server_sessions[0]); i++)
		CHECK(!http_server_sessions[i].reserved && !http_server_sessions[i].expires);
	CloseHandle(flush_started);
	CloseHandle(finish_flush);
	flush_started = finish_flush = NULL;

	/* The committed code stays consumed even though policy revocation discarded its response. */
	request(valid,"HTTP/1.0 401 ");
	CHECK(http_server_account_limit.failures == 1);
	http_server_sessions_reset();
}

static void test_cache_controls(void)
{
	http_server_client_t range = {0};
	http_server_client_t listing = {0};
	const char *private_policy = "Cache-Control: private, no-store\r\n";
	http_server_totp_enabled = 0;
	http_server_ip_whitelist = (utf8 *)"192.0.2.5";

	request("\r\n","HTTP/1.0 200 ");
	CHECK(strstr(response,private_policy));
	request_from(6,"\r\n","HTTP/1.0 401 ");
	CHECK(strstr(response,private_policy));
	http_server_file_header(&range,(const utf8 *)"text/plain",100,130065084536092528ULL,0,1,5,10);
	http_server_client_flush(&range);
	collect_response(&range,"HTTP/1.0 206 ");
	CHECK(strstr(response,private_policy));
	http_server_client_send_header(&listing);
	http_server_client_flush(&listing);
	collect_response(&listing,"HTTP/1.0 200 ");
	CHECK(strstr(response,private_policy));

	http_server_username = http_server_password = (utf8 *)"";
	request("\r\n","HTTP/1.0 200 ");
	CHECK(strstr(response,"Cache-Control: private, max-age=3600\r\n"));
	CHECK(!strstr(response,private_policy));
}

static void test_account_limit(void)
{
	const char *wrong_name = "Authorization: Basic Ym9iOjAwMDAwMA==\r\n\r\n";
	const char *wrong_code = "Authorization: Basic YWxpY2U6c2F2ZWQ=\r\n\r\n";
	unsigned int i;

	http_server_sessions_reset();
	for (i = 1; i <= HTTP_SERVER_ACCOUNT_FAILURE_LIMIT; i++)
	{
		request_from(i,wrong_name,"HTTP/1.0 401 ");
	}
	request_from(200,wrong_code,"HTTP/1.0 401 ");
	for (i = 1; i < HTTP_SERVER_ACCOUNT_FAILURE_LIMIT; i++)
	{
		request_from(i,wrong_code,"HTTP/1.0 401 ");
	}
	request_from(201,wrong_code,"HTTP/1.0 429 ");
	http_server_sessions_reset();
}

int main(void)
{
	static char oversized[HTTP_SERVER_MAX_HEADER_BYTES+16];
	const char *cookie_value;
	const char *auth="Authorization: Basic YWxpY2U6MDgxODA0\r\n\r\n";
	char cookies[256];
	char first_cookie_name[128];
	char set_cookie_prefix[160];
	unsigned int failure;

	{
		FILETIME now;
		GetSystemTimeAsFileTime(&now);
		swprintf(test_replay_registry,sizeof(test_replay_registry)/sizeof(WCHAR),
			L"Software\\EverythingHttpRequestTest-%lu-%08lx%08lx",GetCurrentProcessId(),
			now.dwHighDateTime,now.dwLowDateTime);
	}
	setup();
	CHECK(http_server_init_cookie_name());
	CHECK(strlen(http_server_cookie_name) < sizeof(first_cookie_name));
	strcpy(first_cookie_name,http_server_cookie_name);
	snprintf(set_cookie_prefix,sizeof(set_cookie_prefix),"Set-Cookie: %s=",first_cookie_name);
	request("\r\n","HTTP/1.0 401 ");
	request(auth,"HTTP/1.0 200 ");
	cookie_value=strstr(response,set_cookie_prefix);
	CHECK(cookie_value);
	cookie_value += strlen(set_cookie_prefix);
	CHECK(cookie_value[HTTP_SERVER_SESSION_TOKEN_LEN]==';');
	CHECK(strstr(cookie_value,"HttpOnly") && strstr(cookie_value,"SameSite=Strict"));
	snprintf(cookies,sizeof(cookies),"Cookie: x=ignored; %s=%.*s\r\n\r\n",
		first_cookie_name,HTTP_SERVER_SESSION_TOKEN_LEN,cookie_value);
	request(auth,"HTTP/1.0 401 ");
	request(cookies,"HTTP/1.0 200 ");
	/* A separate listener must ignore the other listener's cookie name, even
	 * when the test deliberately leaves its token in the same session table. */
	http_server_cookie_name[0] = 0;
	CHECK(http_server_init_cookie_name());
	CHECK(strcmp(http_server_cookie_name,first_cookie_name) != 0);
	request(cookies,"HTTP/1.0 401 ");
	strcpy(http_server_cookie_name,first_cookie_name);
	http_server_sessions_reset();
	request(cookies,"HTTP/1.0 401 ");

	test_deferred_claims();

	/* The RFC 6238 SHA-1 value at this step is 69279037 (six digits: 279037). */
	test_seconds = 2000000000;
	http_server_secure_cookies = 1;
	request("Authorization: Basic YWxpY2U6Mjc5MDM3\r\n\r\n","HTTP/1.0 200 ");
	CHECK(strstr(response,"; Secure\r\n"));
	http_server_secure_cookies = 0;
	test_seconds = 20000000000ULL;
	request("X-Forwarded-Proto: https\r\nAuthorization: Basic YWxpY2U6MzUzMTMw\r\n\r\n","HTTP/1.0 200 ");
	CHECK(strstr(response,"; Secure\r\n"));
	for (failure = 0; failure < HTTP_SERVER_PEER_FAILURE_LIMIT; failure++)
	{
		request("Authorization: Basic YWxpY2U6c2F2ZWQ=\r\n\r\n","HTTP/1.0 401 ");
	}
	request("Authorization: Basic YWxpY2U6c2F2ZWQ=\r\n\r\n","HTTP/1.0 429 ");
	CHECK(strstr(response,"Retry-After: "));

	memcpy(oversized,"Authorization: ",15);
	memset(oversized+15,'x',HTTP_SERVER_MAX_AUTH_BYTES+1);
	strcpy(oversized+15+HTTP_SERVER_MAX_AUTH_BYTES+1,"\r\n\r\n");
	request(oversized,"HTTP/1.0 431 ");
	memset(oversized,'x',HTTP_SERVER_MAX_HEADER_BYTES);
	oversized[HTTP_SERVER_MAX_HEADER_BYTES]=0;
	request(oversized,"HTTP/1.0 431 ");
	test_account_limit();
	http_server_totp_enabled=0;
	request("Authorization: Basic YWxpY2U6c2F2ZWQ=\r\n\r\n","HTTP/1.0 200 ");
	test_cache_controls();
	finish_auth_jobs();
	DestroyWindow(server.hwnd);
	http_server_auth_kill();
	RegDeleteKeyW(HKEY_CURRENT_USER,test_replay_registry);
	puts("HTTP authentication request checks passed.");
	return 0;
}
