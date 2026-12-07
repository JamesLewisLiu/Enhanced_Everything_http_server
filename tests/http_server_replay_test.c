/* Windows regression for durable TOTP claims. Each test run uses a temporary
 * HKCU subkey, shared only with the two child copies started by this test. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static WCHAR registry_path[128];
#define HTTP_SERVER_TOTP_REPLAY_REGISTRY_PATH registry_path
#include "../src/http_server_auth.h"
#include "../src/http_server_replay.h"

static const unsigned char first_key[] = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
static const unsigned char alternate_spelling[] = "gezdgnbvgy3tqojq gezdgnbvgy3tqojq";
static const unsigned char first_key_with_zero[] = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQAA";
static const unsigned char other_key[] = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJR";
/* Legacy SHA-256 values for other_key and the same key with an appended zero. */
static const WCHAR old_id[] = L"239abedde48241c10a2c95837f82d2c242e5964ec708107fe6cad668b5743437";
static const WCHAR old_padded_id[] = L"33fd38d847daa76281aeb8af95a6d5d65d6b116104fca76fd096b2fc9eba309b";
static const WCHAR other_id[] = L"v2-e5e46e8e19cca70f956622fefcd9857cc4cfd626e0b4d2d7a7f071bd8ce5ff85";

static int race_test(const WCHAR *run_id)
{
	WCHAR program[MAX_PATH], args[160];
	PROCESS_INFORMATION children[2] = {{0}};
	DWORD results[2] = {2,2};
	STARTUPINFOW si = {0};
	SECURITY_ATTRIBUTES attributes = {sizeof(attributes),NULL,TRUE};
	HANDLE ready, start;
	int i, both_ready = 0;
	si.cb = sizeof(si);
	if (!GetModuleFileNameW(NULL,program,MAX_PATH)) return 0;
	ready = CreateSemaphoreW(&attributes,0,2,NULL);
	start = CreateEventW(&attributes,TRUE,FALSE,NULL);
	if (ready && start)
	{
		for (i = 0; i < 2; i++)
		{
			_snwprintf(args,160,L"replay-test worker %ls %p %p %d",run_id,ready,start,i);
			if (!CreateProcessW(program,args,NULL,NULL,TRUE,0,NULL,NULL,&si,&children[i])) break;
		}
		if (i == 2 && WaitForSingleObject(ready,15000) == WAIT_OBJECT_0 &&
			WaitForSingleObject(ready,15000) == WAIT_OBJECT_0) both_ready = 1;
		SetEvent(start);
	}
	for (i = 0; i < 2; i++)
	{
		if (children[i].hProcess)
		{
			if (WaitForSingleObject(children[i].hProcess,15000) == WAIT_OBJECT_0)
				GetExitCodeProcess(children[i].hProcess,&results[i]);
			CloseHandle(children[i].hThread);
			CloseHandle(children[i].hProcess);
		}
	}
	if (ready) CloseHandle(ready);
	if (start) CloseHandle(start);
	return both_ready && ((results[0] == 0 && results[1] == 1) || (results[0] == 1 && results[1] == 0));
}

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"Check failed at line %d\n",__LINE__); goto cleanup; } } while (0)

int main(int argc,char **argv)
{
	WCHAR run_id[32];
	HKEY key = NULL;
	ULONGLONG old_mark = 97, padded_mark = 150;
	DWORD size = sizeof(old_mark), type = 0;
	int result = 1;

	http_server_auth_init();
	if (argc == 6 && !strcmp(argv[1],"worker"))
	{
		size_t length = strlen(argv[2]);
		HANDLE ready = (HANDLE)(ULONG_PTR)strtoull(argv[3],NULL,16);
		HANDLE start = (HANDLE)(ULONG_PTR)strtoull(argv[4],NULL,16);
		const unsigned char *secret = !strcmp(argv[5],"0") ? first_key : first_key_with_zero;
		if (!length || length >= 32 || strspn(argv[2],"0123456789-") != length) return 2;
		_snwprintf(registry_path,128,L"Software\\EverythingHTTPServerReplayTest-%hs",argv[2]);
		if (!ReleaseSemaphore(ready,1,NULL) || WaitForSingleObject(start,15000) != WAIT_OBJECT_0) return 2;
		result = http_server_claim_totp_step(secret,200,200,0);
		http_server_auth_kill();
		return result < 0 ? 2 : result;
	}

	_snwprintf(run_id,32,L"%lu-%lu",(unsigned long)GetCurrentProcessId(),(unsigned long)GetTickCount());
	_snwprintf(registry_path,128,L"Software\\EverythingHTTPServerReplayTest-%ls",run_id);
	CHECK(http_server_totp_same_key(first_key,first_key_with_zero));
	CHECK(!http_server_totp_same_key(first_key,other_key));
	CHECK(http_server_claim_totp_step(first_key,99,100,101) == 0);
	CHECK(http_server_claim_totp_step(first_key,100,100,0) == 0);
	CHECK(http_server_claim_totp_step(first_key,102,102,0) == 1);
	CHECK(http_server_claim_totp_step(alternate_spelling,102,103,0) == 0);
	CHECK(http_server_claim_totp_step(first_key_with_zero,102,103,0) == 0);
	CHECK(http_server_claim_totp_step(first_key,98,98,0) == -2);
	CHECK(race_test(run_id));
	CHECK(http_server_claim_totp_step(first_key,200,200,0) == 0);

	CHECK(RegOpenKeyExW(HKEY_CURRENT_USER,registry_path,0,KEY_QUERY_VALUE|KEY_SET_VALUE|KEY_WOW64_64KEY,&key) == ERROR_SUCCESS);
	CHECK(RegSetValueExW(key,old_id,0,REG_QWORD,(const BYTE *)&old_mark,sizeof(old_mark)) == ERROR_SUCCESS);
	CHECK(RegSetValueExW(key,old_padded_id,0,REG_QWORD,(const BYTE *)&padded_mark,sizeof(padded_mark)) == ERROR_SUCCESS);
	CHECK(http_server_claim_totp_step(other_key,98,98,0) == -2);
	CHECK(http_server_claim_totp_step(other_key,150,150,0) == 0);
	CHECK(http_server_claim_totp_step(other_key,151,151,0) == 1);
	CHECK(http_server_claim_totp_step(other_key,151,151,0) == 0);
	CHECK(RegQueryValueExW(key,old_id,NULL,&type,(BYTE *)&old_mark,&size) == ERROR_SUCCESS);
	CHECK(type == REG_QWORD && size == sizeof(old_mark) && old_mark == 151);
	padded_mark = 152;
	CHECK(RegSetValueExW(key,old_padded_id,0,REG_QWORD,(const BYTE *)&padded_mark,sizeof(padded_mark)) == ERROR_SUCCESS);
	CHECK(http_server_claim_totp_step(other_key,152,152,0) == 0);
	CHECK(RegSetValueExW(key,other_id,0,REG_BINARY,(const BYTE *)"x",1) == ERROR_SUCCESS);
	CHECK(http_server_claim_totp_step(other_key,205,205,0) == -1);
	result = 0;
	puts("Cross-process TOTP replay checks passed");

cleanup:
	if (key) RegCloseKey(key);
	RegDeleteKeyExW(HKEY_CURRENT_USER,registry_path,KEY_WOW64_64KEY,0);
	http_server_auth_kill();
	return result;
}
