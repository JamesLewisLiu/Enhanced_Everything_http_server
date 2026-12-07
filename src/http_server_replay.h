/* Keep the most recently accepted time step across sessions, plugin reloads,
 * clock adjustments and processes running under the same Windows account. */
#ifndef HTTP_SERVER_TOTP_REPLAY_REGISTRY_PATH
#define HTTP_SERVER_TOTP_REPLAY_REGISTRY_PATH L"Software\\voidtools\\Everything\\HTTP Server\\TOTP Replay"
#endif

#define HTTP_SERVER_REPLAY_DIGEST_CHARS 64
#define HTTP_SERVER_REPLAY_MUTEX_PREFIX L"Global\\Everything.HTTPServer.TOTP."

/* Identify decoded key bytes, so alternate Base32 spelling or padding cannot
 * create a second replay history for the same authenticator. */
static int http_server_totp_key_id(const unsigned char *secret,WCHAR *id)
{
	static const WCHAR hex[] = L"0123456789abcdef";
	BCRYPT_ALG_HANDLE provider;
	unsigned char key[HTTP_SERVER_TOTP_KEY_MAX];
	unsigned char digest[HTTP_SERVER_REPLAY_DIGEST_CHARS / 2];
	unsigned int length, i;
	int ok = 0;

	if (!http_server_bcrypt_open || !http_server_bcrypt_hash || !http_server_bcrypt_close) return 0;
	length = http_server_totp_key(secret,key);
	if (length && http_server_bcrypt_open(&provider,BCRYPT_SHA256_ALGORITHM,NULL,0) == 0)
	{
		ok = http_server_bcrypt_hash(provider,NULL,0,key,length,digest,sizeof(digest)) == 0;
		http_server_bcrypt_close(provider,0);
	}
	SecureZeroMemory(key,sizeof(key));
	if (ok)
	{
		for (i = 0; i < sizeof(digest); i++)
		{
			id[2*i] = hex[digest[i] >> 4];
			id[2*i+1] = hex[digest[i] & 15];
		}
		id[HTTP_SERVER_REPLAY_DIGEST_CHARS] = 0;
	}
	SecureZeroMemory(digest,sizeof(digest));
	return ok;
}

/* 1 claimed, 0 already consumed, -1 unavailable, -2 clock behind watermark. */
static int http_server_update_totp_mark(HKEY key,const WCHAR *id,ULONGLONG matched_step,
	ULONGLONG current_step,ULONGLONG migration_floor)
{
	ULONGLONG last = 0;
	DWORD size = sizeof(last), type = 0;
	LONG status = RegQueryValueExW(key,id,NULL,&type,(BYTE *)&last,&size);
	int result = 1;

	if (status == ERROR_SUCCESS)
	{
		if (type != REG_QWORD || size != sizeof(last)) return -1;
		if (last > current_step && last - current_step > 1) return -2;
		if (matched_step <= last) return 0;
	}
	else if (status == ERROR_FILE_NOT_FOUND)
	{
		if (migration_floor && matched_step <= migration_floor)
		{
			matched_step = migration_floor;
			result = 0;
		}
	}
	else return -1;

	status = RegSetValueExW(key,id,0,REG_QWORD,(const BYTE *)&matched_step,sizeof(matched_step));
	if (status != ERROR_SUCCESS || RegFlushKey(key) != ERROR_SUCCESS) return -1;
	return result;
}

/* Call only after the submitted code matches. The named mutex serializes the
 * compare-and-set for multiple Everything instances and Windows sessions. */
static int http_server_claim_totp_step(const unsigned char *secret,ULONGLONG matched_step,
	ULONGLONG current_step,ULONGLONG migration_floor)
{
	WCHAR name[(sizeof(HTTP_SERVER_REPLAY_MUTEX_PREFIX) / sizeof(WCHAR)) + HTTP_SERVER_REPLAY_DIGEST_CHARS]
		= HTTP_SERVER_REPLAY_MUTEX_PREFIX;
	WCHAR *id = name + (sizeof(HTTP_SERVER_REPLAY_MUTEX_PREFIX) / sizeof(WCHAR)) - 1;
	HANDLE mutex;
	DWORD waited;
	int result = -1;

	if (!http_server_totp_key_id(secret,id)) return -1;
	mutex = CreateMutexW(NULL,FALSE,name);
	if (!mutex) return -1;
	waited = WaitForSingleObject(mutex,1000);
	if (waited == WAIT_OBJECT_0 || waited == WAIT_ABANDONED)
	{
		HKEY key;
		if (RegCreateKeyExW(HKEY_CURRENT_USER,HTTP_SERVER_TOTP_REPLAY_REGISTRY_PATH,0,NULL,REG_OPTION_NON_VOLATILE,
			KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,NULL,&key,NULL) == ERROR_SUCCESS)
		{
			result = http_server_update_totp_mark(key,id,matched_step,current_step,migration_floor);
			RegCloseKey(key);
		}
		ReleaseMutex(mutex);
	}
	CloseHandle(mutex);
	return result;
}
