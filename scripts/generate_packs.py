#!/usr/bin/env python3
"""Reproducible external pack generator for Hand of Zeus (.ztil + .zsigpack).

Produces zero-binary-bloat runtime type library (.ztil) and signature (.zsigpack)
packs for 9 standard ecosystems:
  1. glibc
  2. musl
  3. POSIX
  4. Win32 SDK
  5. MSVC CRT
  6. OpenSSL
  7. zlib
  8. FreeRTOS
  9. Zephyr

Usage:
  python3 scripts/generate_packs.py --zeus-bin target/release/zeus-headless --out-dir ~/.local/share/zeus/packs
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


POSIX_HEADER = """
typedef int64_t ssize_t;
typedef uint64_t size_t;
typedef int64_t off_t;
typedef int32_t pid_t;
typedef uint32_t uid_t;
typedef uint32_t gid_t;
typedef uint32_t mode_t;
typedef uint32_t socklen_t;
typedef int64_t time_t;

struct timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};

struct timeval {
    int64_t tv_sec;
    int64_t tv_usec;
};

struct sockaddr {
    uint16_t sa_family;
    uint8_t sa_data[14];
};

struct sockaddr_in {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t sin_zero[8];
};

struct sockaddr_in6 {
    uint16_t sin6_family;
    uint16_t sin6_port;
    uint32_t sin6_flowinfo;
    uint8_t sin6_addr[16];
    uint32_t sin6_scope_id;
};

struct addrinfo {
    int32_t ai_flags;
    int32_t ai_family;
    int32_t ai_socktype;
    int32_t ai_protocol;
    uint32_t ai_addrlen;
    struct sockaddr *ai_addr;
    char *ai_canonname;
    struct addrinfo *ai_next;
};

struct pollfd {
    int32_t fd;
    int16_t events;
    int16_t revents;
};

struct iovec {
    void *iov_base;
    uint64_t iov_len;
};

struct msghdr {
    void *msg_name;
    uint32_t msg_namelen;
    struct iovec *msg_iov;
    uint64_t msg_iovlen;
    void *msg_control;
    uint64_t msg_controllen;
    int32_t msg_flags;
};

struct stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint64_t st_nlink;
    uint32_t st_mode;
    uint32_t st_uid;
    uint32_t st_gid;
    int32_t _pad0;
    uint64_t st_rdev;
    int64_t st_size;
    int64_t st_blksize;
    int64_t st_blocks;
    struct timespec st_atim;
    struct timespec st_mtim;
    struct timespec st_ctim;
};

struct rlimit {
    uint64_t rlim_cur;
    uint64_t rlim_max;
};

struct sigaction {
    void *sa_handler;
    uint64_t sa_flags;
    void *sa_restorer;
    uint64_t sa_mask[16];
};

struct termios {
    uint32_t c_iflag;
    uint32_t c_oflag;
    uint32_t c_cflag;
    uint32_t c_lflag;
    uint8_t c_line;
    uint8_t c_cc[32];
    uint32_t c_ispeed;
    uint32_t c_ospeed;
};

int open(const char *pathname, int flags);
int close(int fd);
int64_t read(int fd, void *buf, uint64_t count);
int64_t write(int fd, const void *buf, uint64_t count);
int64_t lseek(int fd, int64_t offset, int whence);
int stat(const char *pathname, struct stat *statbuf);
int fstat(int fd, struct stat *statbuf);
int lstat(const char *pathname, struct stat *statbuf);
int access(const char *pathname, int mode);
int unlink(const char *pathname);
int mkdir(const char *pathname, uint32_t mode);
int rmdir(const char *pathname);
int chdir(const char *path);
char *getcwd(char *buf, uint64_t size);
int dup(int oldfd);
int dup2(int oldfd, int newfd);
int pipe(int *pipefd);
int fcntl(int fd, int cmd);
int ioctl(int fd, uint64_t request);
int poll(struct pollfd *fds, uint64_t nfds, int timeout);
int socket(int domain, int type, int protocol);
int bind(int sockfd, const struct sockaddr *addr, uint32_t addrlen);
int listen(int sockfd, int backlog);
int accept(int sockfd, struct sockaddr *addr, uint32_t *addrlen);
int connect(int sockfd, const struct sockaddr *addr, uint32_t addrlen);
int64_t send(int sockfd, const void *buf, uint64_t len, int flags);
int64_t recv(int sockfd, void *buf, uint64_t len, int flags);
int setsockopt(int sockfd, int level, int optname, const void *optval, uint32_t optlen);
int getsockopt(int sockfd, int level, int optname, void *optval, uint32_t *optlen);
int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res);
void freeaddrinfo(struct addrinfo *res);
int sigaction(int signum, const struct sigaction *act, struct sigaction *oldact);
int kill(int pid, int sig);
int fork(void);
int execve(const char *pathname, char **argv, char **envp);
int waitpid(int pid, int *wstatus, int options);
int getpid(void);
int getppid(void);
uint32_t getuid(void);
uint32_t getgid(void);
void *mmap(void *addr, uint64_t length, int prot, int flags, int fd, int64_t offset);
int munmap(void *addr, uint64_t length);
int mprotect(void *addr, uint64_t len, int prot);
int clock_gettime(int clockid, struct timespec *tp);
int nanosleep(const struct timespec *req, struct timespec *rem);
int tcgetattr(int fd, struct termios *termios_p);
int tcsetattr(int fd, int optional_actions, const struct termios *termios_p);
int pthread_mutex_lock(void *mutex);
int pthread_mutex_unlock(void *mutex);
int pthread_mutex_init(void *mutex, const void *attr);
int pthread_mutex_destroy(void *mutex);
"""

GLIBC_HEADER = """
typedef struct _IO_FILE FILE;
typedef uint64_t size_t;
typedef int64_t ssize_t;

void *malloc(uint64_t size);
void *calloc(uint64_t nmemb, uint64_t size);
void *realloc(void *ptr, uint64_t size);
void free(void *ptr);
void *memcpy(void *dest, const void *src, uint64_t n);
void *memmove(void *dest, const void *src, uint64_t n);
void *memset(void *s, int c, uint64_t n);
int memcmp(const void *s1, const void *s2, uint64_t n);
void *memchr(const void *s, int c, uint64_t n);
uint64_t strlen(const char *s);
uint64_t strnlen(const char *s, uint64_t maxlen);
int strcmp(const char *s1, const char *s2);
int strncmp(const char *s1, const char *s2, uint64_t n);
int strcasecmp(const char *s1, const char *s2);
char *strcpy(char *dest, const char *src);
char *strncpy(char *dest, const char *src, uint64_t n);
char *strcat(char *dest, const char *src);
char *strchr(const char *s, int c);
char *strrchr(const char *s, int c);
char *strstr(const char *haystack, const char *needle);
char *strdup(const char *s);
char *strndup(const char *s, uint64_t n);
int atoi(const char *nptr);
int64_t strtol(const char *nptr, char **endptr, int base);
uint64_t strtoul(const char *nptr, char **endptr, int base);
FILE *fopen(const char *pathname, const char *mode);
int fclose(FILE *stream);
uint64_t fread(void *ptr, uint64_t size, uint64_t nmemb, FILE *stream);
uint64_t fwrite(const void *ptr, uint64_t size, uint64_t nmemb, FILE *stream);
int fflush(FILE *stream);
int feof(FILE *stream);
int ferror(FILE *stream);
int fseek(FILE *stream, int64_t offset, int whence);
int64_t ftell(FILE *stream);
char *fgets(char *s, int size, FILE *stream);
int fputs(const char *s, FILE *stream);
int puts(const char *s);
int printf(const char *format);
int fprintf(FILE *stream, const char *format);
int snprintf(char *str, uint64_t size, const char *format);
void exit(int status);
void _exit(int status);
void abort(void);
char *getenv(const char *name);
int setenv(const char *name, const char *value, int overwrite);
char *strerror(int errnum);
int *__errno_location(void);
void qsort(void *base, uint64_t nmemb, uint64_t size, void *compar);
void *bsearch(const void *key, const void *base, uint64_t nmemb, uint64_t size, void *compar);
"""

MUSL_HEADER = """
typedef struct _IO_FILE FILE;
typedef uint64_t size_t;

void *malloc(uint64_t size);
void *calloc(uint64_t nmemb, uint64_t size);
void *realloc(void *ptr, uint64_t size);
void free(void *ptr);
void *memcpy(void *dest, const void *src, uint64_t n);
void *memmove(void *dest, const void *src, uint64_t n);
void *memset(void *s, int c, uint64_t n);
int memcmp(const void *s1, const void *s2, uint64_t n);
uint64_t strlen(const char *s);
int strcmp(const char *s1, const char *s2);
int strncmp(const char *s1, const char *s2, uint64_t n);
char *strcpy(char *dest, const char *src);
char *strncpy(char *dest, const char *src, uint64_t n);
char *strchr(const char *s, int c);
char *strrchr(const char *s, int c);
char *strstr(const char *haystack, const char *needle);
char *strdup(const char *s);
int __libc_start_main(void *main, int argc, char **argv);
int *__errno_location(void);
void exit(int status);
void _exit(int status);
void abort(void);
int printf(const char *format);
int fprintf(FILE *stream, const char *format);
int snprintf(char *str, uint64_t size, const char *format);
FILE *fopen(const char *pathname, const char *mode);
int fclose(FILE *stream);
uint64_t fread(void *ptr, uint64_t size, uint64_t nmemb, FILE *stream);
uint64_t fwrite(const void *ptr, uint64_t size, uint64_t nmemb, FILE *stream);
int syslog(int priority, const char *format);
"""

WIN32_HEADER = """
typedef void *HANDLE;
typedef void *HWND;
typedef void *HMODULE;
typedef void *HINSTANCE;
typedef void *LPVOID;
typedef const void *LPCVOID;
typedef uint32_t DWORD;
typedef int32_t BOOL;
typedef uint16_t WORD;
typedef uint8_t BYTE;
typedef int64_t LONG;
typedef int64_t LRESULT;
typedef uint64_t WPARAM;
typedef int64_t LPARAM;
typedef uint64_t SOCKET;
typedef const char *LPCSTR;
typedef char *LPSTR;
typedef const uint16_t *LPCWSTR;
typedef uint16_t *LPWSTR;

struct GUID {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t Data4[8];
};

struct FILETIME {
    uint32_t dwLowDateTime;
    uint32_t dwHighDateTime;
};

struct SYSTEMTIME {
    uint16_t wYear;
    uint16_t wMonth;
    uint16_t wDayOfWeek;
    uint16_t wDay;
    uint16_t wHour;
    uint16_t wMinute;
    uint16_t wSecond;
    uint16_t wMilliseconds;
};

struct OVERLAPPED {
    uint64_t Internal;
    uint64_t InternalHigh;
    uint32_t Offset;
    uint32_t OffsetHigh;
    HANDLE hEvent;
};

struct SECURITY_ATTRIBUTES {
    uint32_t nLength;
    LPVOID lpSecurityDescriptor;
    BOOL bInheritHandle;
};

struct CRITICAL_SECTION {
    void *DebugInfo;
    int32_t LockCount;
    int32_t RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    uint64_t SpinCount;
};

struct WIN32_FIND_DATAW {
    uint32_t dwFileAttributes;
    struct FILETIME ftCreationTime;
    struct FILETIME ftLastAccessTime;
    struct FILETIME ftLastWriteTime;
    uint32_t nFileSizeHigh;
    uint32_t nFileSizeLow;
    uint32_t dwReserved0;
    uint32_t dwReserved1;
    uint16_t cFileName[260];
    uint16_t cAlternateFileName[14];
};

struct STARTUPINFOW {
    uint32_t cb;
    LPWSTR lpReserved;
    LPWSTR lpDesktop;
    LPWSTR lpTitle;
    uint32_t dwX;
    uint32_t dwY;
    uint32_t dwXSize;
    uint32_t dwYSize;
    uint32_t dwXCountChars;
    uint32_t dwYCountChars;
    uint32_t dwFillAttribute;
    uint32_t dwFlags;
    uint16_t wShowWindow;
    uint16_t cbReserved2;
    uint8_t *lpReserved2;
    HANDLE hStdInput;
    HANDLE hStdOutput;
    HANDLE hStdError;
};

struct PROCESS_INFORMATION {
    HANDLE hProcess;
    HANDLE hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct WSADATA {
    uint16_t wVersion;
    uint16_t wHighVersion;
    uint16_t iMaxSockets;
    uint16_t iMaxUdpDg;
    char *lpVendorInfo;
    char szDescription[257];
    char szSystemStatus[129];
};

HANDLE CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, struct SECURITY_ATTRIBUTES *lpSecurityAttributes, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile);
HANDLE CreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, struct SECURITY_ATTRIBUTES *lpSecurityAttributes, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile);
BOOL ReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead, DWORD *lpNumberOfBytesRead, struct OVERLAPPED *lpOverlapped);
BOOL WriteFile(HANDLE hFile, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite, DWORD *lpNumberOfBytesWritten, struct OVERLAPPED *lpOverlapped);
BOOL CloseHandle(HANDLE hObject);
DWORD GetLastError(void);
void SetLastError(DWORD dwErrCode);
HMODULE GetModuleHandleW(LPCWSTR lpModuleName);
HMODULE GetModuleHandleA(LPCSTR lpModuleName);
HMODULE LoadLibraryW(LPCWSTR lpLibFileName);
HMODULE LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags);
LPVOID GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
LPVOID VirtualAlloc(LPVOID lpAddress, uint64_t dwSize, DWORD flAllocationType, DWORD flProtect);
BOOL VirtualFree(LPVOID lpAddress, uint64_t dwSize, DWORD dwFreeType);
BOOL VirtualProtect(LPVOID lpAddress, uint64_t dwSize, DWORD flNewProtect, DWORD *lpflOldProtect);
HANDLE GetProcessHeap(void);
LPVOID HeapAlloc(HANDLE hHeap, DWORD dwFlags, uint64_t dwBytes);
LPVOID HeapReAlloc(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem, uint64_t dwBytes);
BOOL HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);
void InitializeCriticalSection(struct CRITICAL_SECTION *lpCriticalSection);
void EnterCriticalSection(struct CRITICAL_SECTION *lpCriticalSection);
void LeaveCriticalSection(struct CRITICAL_SECTION *lpCriticalSection);
void DeleteCriticalSection(struct CRITICAL_SECTION *lpCriticalSection);
HANDLE CreateThread(struct SECURITY_ATTRIBUTES *lpThreadAttributes, uint64_t dwStackSize, LPVOID lpStartAddress, LPVOID lpParameter, DWORD dwCreationFlags, DWORD *lpThreadId);
DWORD WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds);
BOOL CreateProcessW(LPCWSTR lpApplicationName, LPWSTR lpCommandLine, struct SECURITY_ATTRIBUTES *lpProcessAttributes, struct SECURITY_ATTRIBUTES *lpThreadAttributes, BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory, struct STARTUPINFOW *lpStartupInfo, struct PROCESS_INFORMATION *lpProcessInformation);
HANDLE FindFirstFileW(LPCWSTR lpFileName, struct WIN32_FIND_DATAW *lpFindFileData);
BOOL FindNextFileW(HANDLE hFindFile, struct WIN32_FIND_DATAW *lpFindFileData);
BOOL FindClose(HANDLE hFindFile);
HANDLE GetStdHandle(DWORD nStdHandle);
BOOL GetConsoleMode(HANDLE hConsoleHandle, DWORD *lpMode);
BOOL WriteConsoleW(HANDLE hConsoleOutput, LPCVOID lpBuffer, DWORD nNumberOfCharsToWrite, DWORD *lpNumberOfCharsWritten, LPVOID lpReserved);
int32_t MultiByteToWideChar(uint32_t CodePage, DWORD dwFlags, LPCSTR lpMultiByteStr, int32_t cbMultiByte, LPWSTR lpWideCharStr, int32_t cchWideChar);
int32_t WideCharToMultiByte(uint32_t CodePage, DWORD dwFlags, LPCWSTR lpWideCharStr, int32_t cchWideChar, LPSTR lpMultiByteStr, int32_t cbMultiByte, LPCSTR lpDefaultChar, BOOL *lpUsedDefaultChar);
void GetSystemTimeAsFileTime(struct FILETIME *lpSystemTimeAsFileTime);
DWORD GetCurrentProcessId(void);
DWORD GetCurrentThreadId(void);
void ExitProcess(uint32_t uExitCode);
void Sleep(DWORD dwMilliseconds);
int32_t WSAStartup(WORD wVersionRequested, struct WSADATA *lpWSAData);
int32_t WSACleanup(void);
int32_t WSAGetLastError(void);
BOOL TlsFree(DWORD dwTlsIndex);
LPVOID TlsGetValue(DWORD dwTlsIndex);
BOOL TlsSetValue(DWORD dwTlsIndex, LPVOID lpTlsValue);
"""

MSVC_CRT_HEADER = """
typedef uint64_t size_t;
typedef int32_t errno_t;

void *malloc(uint64_t size);
void *calloc(uint64_t count, uint64_t size);
void *realloc(void *ptr, uint64_t size);
void free(void *ptr);
void *memcpy(void *dst, const void *src, uint64_t size);
void *memmove(void *dst, const void *src, uint64_t size);
void *memset(void *dst, int val, uint64_t size);
int memcmp(const void *buf1, const void *buf2, uint64_t size);
uint64_t strlen(const char *str);
int strcmp(const char *str1, const char *str2);
int strncmp(const char *str1, const char *str2, uint64_t max_count);
int _stricmp(const char *str1, const char *str2);
void exit(int status);
void _exit(int status);
void abort(void);
void _invalid_parameter_noinfo_noreturn(void);
int _errno(void);
int _lock(int locknum);
int _unlock(int locknum);
int _initterm(void **pfbegin, void **pfend);
int _initterm_e(void **pfbegin, void **pfend);
int _set_fmode(int mode);
int _configure_narrow_argv(int mode);
int _configure_wide_argv(int mode);
void *__acrt_iob_func(uint32_t index);
int __stdio_common_vfprintf(uint64_t options, void *stream, const char *format, void *locale, void *arglist);
int __stdio_common_vsprintf(uint64_t options, char *buffer, uint64_t buffer_count, const char *format, void *locale, void *arglist);
void __security_check_cookie(uint64_t stack_cookie);
"""

OPENSSL_HEADER = """
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct evp_md_st EVP_MD;
typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
typedef struct evp_cipher_st EVP_CIPHER;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;
typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_method_st SSL_METHOD;
typedef struct bio_st BIO;
typedef struct bio_method_st BIO_METHOD;
typedef struct bignum_st BIGNUM;
typedef struct x509_st X509;
typedef struct rsa_st RSA;
typedef struct ec_key_st EC_KEY;
typedef struct sha256_state_st {
    uint32_t h[8];
    uint32_t Nl;
    uint32_t Nh;
    uint32_t data[16];
    uint32_t num;
    uint32_t md_len;
} SHA256_CTX;

EVP_MD_CTX *EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, void *impl);
int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, uint64_t cnt);
int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, uint8_t *md, uint32_t *s);
const EVP_MD *EVP_sha256(void);
const EVP_MD *EVP_sha512(void);
const EVP_MD *EVP_sha1(void);
const EVP_MD *EVP_md5(void);
EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void);
void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *ctx);
int EVP_EncryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, void *impl, const uint8_t *key, const uint8_t *iv);
int EVP_EncryptUpdate(EVP_CIPHER_CTX *ctx, uint8_t *out, int *outl, const uint8_t *in, int inl);
int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *ctx, uint8_t *out, int *outl);
int EVP_DecryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, void *impl, const uint8_t *key, const uint8_t *iv);
int EVP_DecryptUpdate(EVP_CIPHER_CTX *ctx, uint8_t *out, int *outl, const uint8_t *in, int inl);
int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *ctx, uint8_t *out, int *outl);
const EVP_CIPHER *EVP_aes_256_gcm(void);
const EVP_CIPHER *EVP_aes_256_cbc(void);
const EVP_CIPHER *EVP_aes_128_gcm(void);
void EVP_PKEY_free(EVP_PKEY *pkey);
SSL_CTX *SSL_CTX_new(const SSL_METHOD *meth);
void SSL_CTX_free(SSL_CTX *ctx);
SSL *SSL_new(SSL_CTX *ctx);
void SSL_free(SSL *ssl);
int SSL_connect(SSL *ssl);
int SSL_accept(SSL *ssl);
int SSL_read(SSL *ssl, void *buf, int num);
int SSL_write(SSL *ssl, const void *buf, int num);
int SSL_shutdown(SSL *ssl);
const SSL_METHOD *TLS_client_method(void);
const SSL_METHOD *TLS_server_method(void);
BIO *BIO_new(const BIO_METHOD *type);
int BIO_free(BIO *a);
int BIO_read(BIO *b, void *data, int dlen);
int BIO_write(BIO *b, const void *data, int dlen);
BIGNUM *BN_new(void);
void BN_free(BIGNUM *a);
void X509_free(X509 *a);
void CRYPTO_free(void *ptr, const char *file, int line);
int RAND_bytes(uint8_t *buf, int num);
"""

ZLIB_HEADER = """
typedef uint8_t Bytef;
typedef uint32_t uInt;
typedef uint64_t uLong;
typedef uint64_t uLongf;
typedef void *voidpf;

struct z_stream_s {
    Bytef *next_in;
    uInt avail_in;
    uLong total_in;
    Bytef *next_out;
    uInt avail_out;
    uLong total_out;
    const char *msg;
    void *state;
    void *zalloc;
    void *zfree;
    voidpf zopaque;
    int data_type;
    uLong adler;
    uLong reserved;
};
typedef struct z_stream_s z_stream;

struct gz_header_s {
    int text;
    uLong time;
    int xflags;
    int os;
    Bytef *extra;
    uInt extra_len;
    uInt extra_max;
    Bytef *name;
    uInt name_max;
    Bytef *comment;
    uInt comm_max;
    int hcrc;
    int done;
};
typedef struct gz_header_s gz_header;

const char *zlibVersion(void);
int deflateInit_(z_stream *strm, int level, const char *version, int stream_size);
int deflate(z_stream *strm, int flush);
int deflateEnd(z_stream *strm);
int deflateReset(z_stream *strm);
int inflateInit_(z_stream *strm, const char *version, int stream_size);
int inflateInit2_(z_stream *strm, int windowBits, const char *version, int stream_size);
int inflate(z_stream *strm, int flush);
int inflateEnd(z_stream *strm);
int inflateReset(z_stream *strm);
int compress(Bytef *dest, uLongf *destLen, const Bytef *source, uLong sourceLen);
int compress2(Bytef *dest, uLongf *destLen, const Bytef *source, uLong sourceLen, int level);
int uncompress(Bytef *dest, uLongf *destLen, const Bytef *source, uLong sourceLen);
uLong crc32(uLong crc, const Bytef *buf, uInt len);
uLong adler32(uLong adler, const Bytef *buf, uInt len);
void *gzopen(const char *path, const char *mode);
int gzread(void *file, void *buf, uInt len);
int gzwrite(void *file, const void *buf, uInt len);
int gzclose(void *file);
"""

FREERTOS_HEADER = """
typedef uint32_t TickType_t;
typedef int32_t BaseType_t;
typedef uint32_t UBaseType_t;
typedef uint32_t StackType_t;
typedef uint32_t EventBits_t;
typedef void *TaskHandle_t;
typedef void *QueueHandle_t;
typedef void *SemaphoreHandle_t;
typedef void *TimerHandle_t;
typedef void *EventGroupHandle_t;
typedef void *StreamBufferHandle_t;
typedef void *MessageBufferHandle_t;

struct ListItem_s {
    TickType_t xItemValue;
    struct ListItem_s *pxNext;
    struct ListItem_s *pxPrevious;
    void *pvOwner;
    void *pvContainer;
};
typedef struct ListItem_s ListItem_t;

struct List_s {
    UBaseType_t uxNumberOfItems;
    ListItem_t *pxIndex;
    struct ListItem_s xListEnd;
};
typedef struct List_s List_t;

void vListInitialise(List_t *pxList);
void vListInitialiseItem(ListItem_t *pxItem);
void vListInsert(List_t *pxList, ListItem_t *pxNewListItem);
void vListInsertEnd(List_t *pxList, ListItem_t *pxNewListItem);
UBaseType_t uxListRemove(ListItem_t *pxItemToRemove);
BaseType_t xTaskCreate(void *pxTaskCode, const char *pcName, uint32_t usStackDepth, void *pvParameters, UBaseType_t uxPriority, TaskHandle_t *pxCreatedTask);
void vTaskDelete(TaskHandle_t xTaskToDelete);
void vTaskDelay(TickType_t xTicksToDelay);
void vTaskSuspend(TaskHandle_t xTaskToSuspend);
void vTaskResume(TaskHandle_t xTaskToResume);
void vTaskStartScheduler(void);
void vTaskSuspendAll(void);
BaseType_t xTaskResumeAll(void);
TickType_t xTaskGetTickCount(void);
TickType_t xTaskGetTickCountFromISR(void);
TaskHandle_t xTaskGetCurrentTaskHandle(void);
UBaseType_t uxTaskGetNumberOfTasks(void);
char *pcTaskGetName(TaskHandle_t xTaskToQuery);
QueueHandle_t xQueueGenericCreate(UBaseType_t uxQueueLength, UBaseType_t uxItemSize, uint8_t ucQueueType);
BaseType_t xQueueGenericSend(QueueHandle_t xQueue, const void *pvItemToQueue, TickType_t xTicksToWait, BaseType_t xCopyPosition);
BaseType_t xQueueGenericSendFromISR(QueueHandle_t xQueue, const void *pvItemToQueue, BaseType_t *pxHigherPriorityTaskWoken, BaseType_t xCopyPosition);
BaseType_t xQueueReceive(QueueHandle_t xQueue, void *pvBuffer, TickType_t xTicksToWait);
BaseType_t xQueueReceiveFromISR(QueueHandle_t xQueue, void *pvBuffer, BaseType_t *pxHigherPriorityTaskWoken);
BaseType_t xQueueSemaphoreTake(QueueHandle_t xQueue, TickType_t xTicksToWait);
UBaseType_t uxQueueMessagesWaiting(QueueHandle_t xQueue);
void vQueueDelete(QueueHandle_t xQueue);
QueueHandle_t xQueueCreateMutex(uint8_t ucQueueType);
TimerHandle_t xTimerCreate(const char *pcTimerName, TickType_t xTimerPeriodInTicks, BaseType_t xAutoReload, void *pvTimerID, void *pxCallbackFunction);
BaseType_t xTimerGenericCommand(TimerHandle_t xTimer, BaseType_t xCommandID, TickType_t xOptionalValue, BaseType_t *pxHigherPriorityTaskWoken, TickType_t xTicksToWait);
EventGroupHandle_t xEventGroupCreate(void);
EventBits_t xEventGroupSetBits(EventGroupHandle_t xEventGroup, EventBits_t uxBitsToSet);
EventBits_t xEventGroupClearBits(EventGroupHandle_t xEventGroup, EventBits_t uxBitsToClear);
EventBits_t xEventGroupWaitBits(EventGroupHandle_t xEventGroup, EventBits_t uxBitsToWaitFor, BaseType_t xClearOnExit, BaseType_t xWaitForAllBits, TickType_t xTicksToWait);
void vEventGroupDelete(EventGroupHandle_t xEventGroup);
StreamBufferHandle_t xStreamBufferGenericCreate(uint32_t xBufferSizeBytes, uint32_t xTriggerLevelBytes, BaseType_t xIsMessageBuffer);
uint32_t xStreamBufferSend(StreamBufferHandle_t xStreamBuffer, const void *pvTxData, uint32_t xDataLengthBytes, TickType_t xTicksToWait);
uint32_t xStreamBufferReceive(StreamBufferHandle_t xStreamBuffer, void *pvRxData, uint32_t xBufferLengthBytes, TickType_t xTicksToWait);
void *pvPortMalloc(uint32_t xWantedSize);
void vPortFree(void *pv);
uint32_t xPortGetFreeHeapSize(void);
"""

ZEPHYR_HEADER = """
typedef int64_t k_ticks_t;
struct k_timeout_t {
    k_ticks_t ticks;
};
struct sys_dnode {
    struct sys_dnode *head;
    struct sys_dnode *tail;
};
struct sys_snode {
    struct sys_snode *next;
};
struct sys_slist {
    struct sys_snode *head;
    struct sys_snode *tail;
};
struct k_sem {
    uint32_t count;
    uint32_t limit;
};
struct k_mutex {
    void *owner;
    uint32_t lock_count;
    int32_t owner_orig_prio;
};
struct k_msgq {
    uint32_t msg_size;
    uint32_t max_msgs;
    uint8_t *buffer_start;
    uint8_t *buffer_end;
    uint8_t *read_ptr;
    uint8_t *write_ptr;
    uint32_t used_msgs;
};
struct k_timer {
    void *expiry_fn;
    void *stop_fn;
    uint32_t status;
    void *user_data;
};
struct k_work {
    struct sys_snode node;
    void *handler;
    void *queue;
    uint32_t flags;
};
struct ring_buf {
    uint8_t *buffer;
    uint32_t size;
    uint32_t head;
    uint32_t tail;
};

int k_sem_init(struct k_sem *sem, uint32_t initial_count, uint32_t limit);
int k_sem_take(struct k_sem *sem, struct k_timeout_t timeout);
void k_sem_give(struct k_sem *sem);
void k_sem_reset(struct k_sem *sem);
uint32_t k_sem_count_get(struct k_sem *sem);
int k_mutex_init(struct k_mutex *mutex);
int k_mutex_lock(struct k_mutex *mutex, struct k_timeout_t timeout);
int k_mutex_unlock(struct k_mutex *mutex);
void k_msgq_init(struct k_msgq *msgq, char *buffer, uint32_t msg_size, uint32_t max_msgs);
int k_msgq_put(struct k_msgq *msgq, const void *data, struct k_timeout_t timeout);
int k_msgq_get(struct k_msgq *msgq, void *data, struct k_timeout_t timeout);
void k_msgq_purge(struct k_msgq *msgq);
uint32_t k_msgq_num_used_get(struct k_msgq *msgq);
void k_timer_init(struct k_timer *timer, void *expiry_fn, void *stop_fn);
void k_timer_start(struct k_timer *timer, struct k_timeout_t duration, struct k_timeout_t period);
void k_timer_stop(struct k_timer *timer);
uint32_t k_timer_status_get(struct k_timer *timer);
void k_work_init(struct k_work *work, void *handler);
int k_work_submit(struct k_work *work);
int k_work_cancel(struct k_work *work);
void sys_dlist_init(struct sys_dnode *list);
void sys_dlist_append(struct sys_dnode *list, struct sys_dnode *node);
void sys_dlist_prepend(struct sys_dnode *list, struct sys_dnode *node);
void sys_dlist_remove(struct sys_dnode *node);
void sys_slist_init(struct sys_slist *list);
void sys_slist_append(struct sys_slist *list, struct sys_snode *node);
void sys_slist_prepend(struct sys_slist *list, struct sys_snode *node);
struct sys_snode *sys_slist_get(struct sys_slist *list);
void ring_buf_init(struct ring_buf *buf, uint32_t size, uint8_t *data);
void ring_buf_reset(struct ring_buf *buf);
uint32_t ring_buf_put(struct ring_buf *buf, const uint8_t *data, uint32_t size);
uint32_t ring_buf_get(struct ring_buf *buf, uint8_t *data, uint32_t size);
uint32_t ring_buf_size_get(const struct ring_buf *buf);
"""

DYN_FREERTOS_CONFIG_H = """
#ifndef FREERTOS_CONFIG_H
#define FREERTOS_CONFIG_H
#include <stdint.h>
#define configUSE_PREEMPTION                    1
#define configUSE_PORT_OPTIMISED_TASK_SELECTION 0
#define configUSE_TICKLESS_IDLE                 0
#define configCPU_CLOCK_HZ                      (64000000UL)
#define configTICK_RATE_HZ                      (1000)
#define configMAX_PRIORITIES                    (5)
#define configMINIMAL_STACK_SIZE                ((unsigned short)128)
#define configMAX_TASK_NAME_LEN                 (16)
#define configUSE_16_BIT_TICKS                  0
#define configIDLE_SHOULD_YIELD                 1
#define configUSE_TASK_NOTIFICATIONS            1
#define configTASK_NOTIFICATION_ARRAY_ENTRIES   1
#define configUSE_MUTEXES                       1
#define configUSE_RECURSIVE_MUTEXES             1
#define configUSE_COUNTING_SEMAPHORES           1
#define configUSE_QUEUE_SETS                    0
#define configUSE_TIME_SLICING                  1
#define configUSE_NEWLIB_REENTRANT              0
#define configENABLE_BACKWARD_COMPATIBILITY     0
#define configSUPPORT_STATIC_ALLOCATION         0
#define configSUPPORT_DYNAMIC_ALLOCATION        1
#define configTOTAL_HEAP_SIZE                   ((size_t)(16 * 1024))
#define configUSE_IDLE_HOOK                     0
#define configUSE_TICK_HOOK                     0
#define configCHECK_FOR_STACK_OVERFLOW          0
#define configUSE_MALLOC_FAILED_HOOK            0
#define configUSE_TIMERS                        0
#define configUSE_TRACE_FACILITY                0
#define configPRIO_BITS                         4
#define configLIBRARY_LOWEST_INTERRUPT_PRIORITY 15
#define configLIBRARY_MAX_SYSCALL_INTERRUPT_PRIORITY 5
#define configKERNEL_INTERRUPT_PRIORITY         (configLIBRARY_LOWEST_INTERRUPT_PRIORITY << (8 - configPRIO_BITS))
#define configMAX_SYSCALL_INTERRUPT_PRIORITY    (configLIBRARY_MAX_SYSCALL_INTERRUPT_PRIORITY << (8 - configPRIO_BITS))
#define configASSERT(x)                         do { if (!(x)) { for (;;) {} } } while (0)
#define INCLUDE_vTaskPrioritySet                1
#define INCLUDE_uxTaskPriorityGet               1
#define INCLUDE_vTaskDelete                     1
#define INCLUDE_vTaskSuspend                    1
#define INCLUDE_vTaskDelayUntil                 1
#define INCLUDE_vTaskDelay                      1
#define INCLUDE_xTaskGetSchedulerState          1
#define INCLUDE_uxTaskGetStackHighWaterMark     1
#endif
"""

MINIMAL_FREERTOS_CONFIG_H = """
#ifndef FREERTOS_CONFIG_H
#define FREERTOS_CONFIG_H
#include <stdint.h>
#define configUSE_PREEMPTION                    1
#define configUSE_PORT_OPTIMISED_TASK_SELECTION 0
#define configUSE_TICKLESS_IDLE                 0
#define configCPU_CLOCK_HZ                      (64000000UL)
#define configTICK_RATE_HZ                      (1000)
#define configMAX_PRIORITIES                    (8)
#define configMINIMAL_STACK_SIZE                ((unsigned short)128)
#define configMAX_TASK_NAME_LEN                 (16)
#define configUSE_16_BIT_TICKS                  0
#define configIDLE_SHOULD_YIELD                 1
#define configUSE_TASK_NOTIFICATIONS            1
#define configTASK_NOTIFICATION_ARRAY_ENTRIES   3
#define configUSE_MUTEXES                       1
#define configUSE_RECURSIVE_MUTEXES             1
#define configUSE_COUNTING_SEMAPHORES           1
#define configUSE_QUEUE_SETS                    0
#define configUSE_TIME_SLICING                  1
#define configUSE_NEWLIB_REENTRANT              0
#define configENABLE_BACKWARD_COMPATIBILITY     0
#define configNUM_THREAD_LOCAL_STORAGE_POINTERS 5
#define configSTACK_DEPTH_TYPE                  uint32_t
#define configSUPPORT_STATIC_ALLOCATION         1
#define configSUPPORT_DYNAMIC_ALLOCATION        1
#define configTOTAL_HEAP_SIZE                   ((size_t)(32 * 1024))
#define configAPPLICATION_ALLOCATED_HEAP        0
#define configUSE_IDLE_HOOK                     0
#define configUSE_TICK_HOOK                     0
#define configCHECK_FOR_STACK_OVERFLOW          0
#define configUSE_MALLOC_FAILED_HOOK            0
#define configUSE_TIMERS                        1
#define configTIMER_TASK_PRIORITY               (2)
#define configTIMER_QUEUE_LENGTH                10
#define configTIMER_TASK_STACK_DEPTH            256
#define configPRIO_BITS                         3
#define configLIBRARY_LOWEST_INTERRUPT_PRIORITY 7
#define configLIBRARY_MAX_SYSCALL_INTERRUPT_PRIORITY 2
#define configKERNEL_INTERRUPT_PRIORITY         (configLIBRARY_LOWEST_INTERRUPT_PRIORITY << (8 - configPRIO_BITS))
#define configMAX_SYSCALL_INTERRUPT_PRIORITY    (configLIBRARY_MAX_SYSCALL_INTERRUPT_PRIORITY << (8 - configPRIO_BITS))
#define configASSERT(x)                         do { if ((x) == 0) { for (;;) {} } } while (0)
#define INCLUDE_vTaskPrioritySet                1
#define INCLUDE_uxTaskPriorityGet               1
#define INCLUDE_vTaskDelete                     1
#define INCLUDE_vTaskSuspend                    1
#define INCLUDE_vTaskDelayUntil                 1
#define INCLUDE_vTaskDelay                      1
#define INCLUDE_xTaskGetSchedulerState          1
#define INCLUDE_xTaskGetCurrentTaskHandle       1
#define INCLUDE_uxTaskGetStackHighWaterMark     1
#define INCLUDE_xTimerPendFunctionCall          1
#define INCLUDE_xTaskGetHandle                  1
#define INCLUDE_xEventGroupSetBitFromISR        1
#endif
"""

FREERTOS_REF_C = r"""
#include <stdint.h>
#include <stddef.h>

typedef uint32_t TickType_t;
typedef int32_t BaseType_t;
typedef uint32_t UBaseType_t;

typedef struct xLIST_ITEM {
    TickType_t xItemValue;
    struct xLIST_ITEM *pxNext;
    struct xLIST_ITEM *pxPrevious;
    void *pvOwner;
    void *pvContainer;
} ListItem_t;

typedef struct xLIST {
    UBaseType_t uxNumberOfItems;
    ListItem_t *pxIndex;
    ListItem_t xListEnd;
} List_t;

void vListInitialise(List_t *const pxList) {
    pxList->pxIndex = &(pxList->xListEnd);
    pxList->xListEnd.xItemValue = 0xFFFFFFFFUL;
    pxList->xListEnd.pxNext = &(pxList->xListEnd);
    pxList->xListEnd.pxPrevious = &(pxList->xListEnd);
    pxList->uxNumberOfItems = 0U;
}

void vListInitialiseItem(ListItem_t *const pxItem) {
    pxItem->pvContainer = NULL;
}

void vListInsertEnd(List_t *const pxList, ListItem_t *const pxNewListItem) {
    ListItem_t *const pxIndex = pxList->pxIndex;
    pxNewListItem->pxNext = pxIndex;
    pxNewListItem->pxPrevious = pxIndex->pxPrevious;
    pxIndex->pxPrevious->pxNext = pxNewListItem;
    pxIndex->pxPrevious = pxNewListItem;
    pxNewListItem->pvContainer = (void *)pxList;
    pxList->uxNumberOfItems += 1U;
}

void vListInsert(List_t *const pxList, ListItem_t *const pxNewListItem) {
    ListItem_t *pxIterator;
    const TickType_t xValueOfInsertion = pxNewListItem->xItemValue;
    if (xValueOfInsertion == 0xFFFFFFFFUL) {
        pxIterator = pxList->xListEnd.pxPrevious;
    } else {
        for (pxIterator = &(pxList->xListEnd);
             pxIterator->pxNext->xItemValue <= xValueOfInsertion;
             pxIterator = pxIterator->pxNext) {
        }
    }
    pxNewListItem->pxNext = pxIterator->pxNext;
    pxNewListItem->pxNext->pxPrevious = pxNewListItem;
    pxNewListItem->pxPrevious = pxIterator;
    pxIterator->pxNext = pxNewListItem;
    pxNewListItem->pvContainer = (void *)pxList;
    pxList->uxNumberOfItems += 1U;
}

UBaseType_t uxListRemove(ListItem_t *const pxItemToRemove) {
    List_t *const pxList = (List_t *)pxItemToRemove->pvContainer;
    pxItemToRemove->pxNext->pxPrevious = pxItemToRemove->pxPrevious;
    pxItemToRemove->pxPrevious->pxNext = pxItemToRemove->pxNext;
    if (pxList->pxIndex == pxItemToRemove) {
        pxList->pxIndex = pxItemToRemove->pxPrevious;
    }
    pxItemToRemove->pvContainer = NULL;
    pxList->uxNumberOfItems -= 1U;
    return pxList->uxNumberOfItems;
}

typedef struct QueueDef {
    uint8_t *pcHead;
    uint8_t *pcWriteTo;
    uint8_t *pcReadFrom;
    UBaseType_t uxMessagesWaiting;
    UBaseType_t uxLength;
    UBaseType_t uxItemSize;
} Queue_t;

UBaseType_t uxQueueMessagesWaiting(Queue_t *pxQueue) {
    return pxQueue ? pxQueue->uxMessagesWaiting : 0U;
}

BaseType_t xQueueGenericSend(Queue_t *pxQueue, const void *pvItemToQueue, TickType_t xTicksToWait, BaseType_t xCopyPosition) {
    (void)xTicksToWait;
    if (!pxQueue || pxQueue->uxMessagesWaiting >= pxQueue->uxLength) {
        return 0;
    }
    uint8_t *dst = (xCopyPosition == 1) ? pxQueue->pcReadFrom : pxQueue->pcWriteTo;
    const uint8_t *src = (const uint8_t *)pvItemToQueue;
    for (UBaseType_t i = 0; i < pxQueue->uxItemSize; ++i) {
        dst[i] = src[i];
    }
    pxQueue->pcWriteTo += pxQueue->uxItemSize;
    if (pxQueue->pcWriteTo >= pxQueue->pcHead + (pxQueue->uxLength * pxQueue->uxItemSize)) {
        pxQueue->pcWriteTo = pxQueue->pcHead;
    }
    pxQueue->uxMessagesWaiting += 1U;
    return 1;
}

BaseType_t xQueueReceive(Queue_t *pxQueue, void *pvBuffer, TickType_t xTicksToWait) {
    (void)xTicksToWait;
    if (!pxQueue || pxQueue->uxMessagesWaiting == 0U) {
        return 0;
    }
    uint8_t *dst = (uint8_t *)pvBuffer;
    const uint8_t *src = pxQueue->pcReadFrom;
    for (UBaseType_t i = 0; i < pxQueue->uxItemSize; ++i) {
        dst[i] = src[i];
    }
    pxQueue->pcReadFrom += pxQueue->uxItemSize;
    if (pxQueue->pcReadFrom >= pxQueue->pcHead + (pxQueue->uxLength * pxQueue->uxItemSize)) {
        pxQueue->pcReadFrom = pxQueue->pcHead;
    }
    pxQueue->uxMessagesWaiting -= 1U;
    return 1;
}
"""

ZEPHYR_REF_C = r"""
#include <stdint.h>
#include <stddef.h>

struct sys_dnode {
    struct sys_dnode *head;
    struct sys_dnode *tail;
};

struct sys_snode {
    struct sys_snode *next;
};

struct sys_slist {
    struct sys_snode *head;
    struct sys_snode *tail;
};

struct k_sem {
    uint32_t count;
    uint32_t limit;
};

struct k_mutex {
    void *owner;
    uint32_t lock_count;
    int32_t owner_orig_prio;
};

struct k_msgq {
    uint32_t msg_size;
    uint32_t max_msgs;
    uint8_t *buffer_start;
    uint8_t *buffer_end;
    uint8_t *read_ptr;
    uint8_t *write_ptr;
    uint32_t used_msgs;
};

struct ring_buf {
    uint8_t *buffer;
    uint32_t size;
    uint32_t head;
    uint32_t tail;
};

void sys_dlist_init(struct sys_dnode *list) {
    list->head = list;
    list->tail = list;
}

void sys_dlist_append(struct sys_dnode *list, struct sys_dnode *node) {
    struct sys_dnode *tail = list->tail;
    node->head = list;
    node->tail = tail;
    tail->head = node;
    list->tail = node;
}

void sys_dlist_prepend(struct sys_dnode *list, struct sys_dnode *node) {
    struct sys_dnode *head = list->head;
    node->head = head;
    node->tail = list;
    head->tail = node;
    list->head = node;
}

void sys_dlist_remove(struct sys_dnode *node) {
    struct sys_dnode *prev = node->tail;
    struct sys_dnode *next = node->head;
    prev->head = next;
    next->tail = prev;
    node->head = NULL;
    node->tail = NULL;
}

void sys_slist_init(struct sys_slist *list) {
    list->head = NULL;
    list->tail = NULL;
}

void sys_slist_append(struct sys_slist *list, struct sys_snode *node) {
    node->next = NULL;
    if (!list->tail) {
        list->head = node;
        list->tail = node;
    } else {
        list->tail->next = node;
        list->tail = node;
    }
}

void sys_slist_prepend(struct sys_slist *list, struct sys_snode *node) {
    node->next = list->head;
    list->head = node;
    if (!list->tail) {
        list->tail = node;
    }
}

struct sys_snode *sys_slist_get(struct sys_slist *list) {
    struct sys_snode *node = list->head;
    if (!node) {
        return NULL;
    }
    list->head = node->next;
    if (list->tail == node) {
        list->tail = NULL;
    }
    node->next = NULL;
    return node;
}

int k_sem_init(struct k_sem *sem, uint32_t initial_count, uint32_t limit) {
    if (!sem || limit == 0U || initial_count > limit) {
        return -22;
    }
    sem->count = initial_count;
    sem->limit = limit;
    return 0;
}

void k_sem_give(struct k_sem *sem) {
    if (sem && sem->count < sem->limit) {
        sem->count += 1U;
    }
}

void k_sem_reset(struct k_sem *sem) {
    if (sem) {
        sem->count = 0U;
    }
}

uint32_t k_sem_count_get(struct k_sem *sem) {
    return sem ? sem->count : 0U;
}

int k_mutex_init(struct k_mutex *mutex) {
    if (!mutex) {
        return -22;
    }
    mutex->owner = NULL;
    mutex->lock_count = 0U;
    mutex->owner_orig_prio = 0;
    return 0;
}

void k_msgq_init(struct k_msgq *msgq, char *buffer, uint32_t msg_size, uint32_t max_msgs) {
    msgq->msg_size = msg_size;
    msgq->max_msgs = max_msgs;
    msgq->buffer_start = (uint8_t *)buffer;
    msgq->buffer_end = msgq->buffer_start + (msg_size * max_msgs);
    msgq->read_ptr = msgq->buffer_start;
    msgq->write_ptr = msgq->buffer_start;
    msgq->used_msgs = 0U;
}

void k_msgq_purge(struct k_msgq *msgq) {
    msgq->read_ptr = msgq->buffer_start;
    msgq->write_ptr = msgq->buffer_start;
    msgq->used_msgs = 0U;
}

uint32_t k_msgq_num_used_get(struct k_msgq *msgq) {
    return msgq ? msgq->used_msgs : 0U;
}

void ring_buf_init(struct ring_buf *buf, uint32_t size, uint8_t *data) {
    buf->buffer = data;
    buf->size = size;
    buf->head = 0U;
    buf->tail = 0U;
}

void ring_buf_reset(struct ring_buf *buf) {
    buf->head = 0U;
    buf->tail = 0U;
}

uint32_t ring_buf_size_get(const struct ring_buf *buf) {
    if (buf->head >= buf->tail) {
        return buf->head - buf->tail;
    }
    return (buf->size - buf->tail) + buf->head;
}

uint32_t ring_buf_put(struct ring_buf *buf, const uint8_t *data, uint32_t size) {
    uint32_t written = 0U;
    while (written < size) {
        uint32_t next = buf->head + 1U;
        if (next >= buf->size) {
            next = 0U;
        }
        if (next == buf->tail) {
            break;
        }
        buf->buffer[buf->head] = data[written++];
        buf->head = next;
    }
    return written;
}

uint32_t ring_buf_get(struct ring_buf *buf, uint8_t *data, uint32_t size) {
    uint32_t count = 0U;
    while (count < size && buf->tail != buf->head) {
        data[count++] = buf->buffer[buf->tail];
        buf->tail += 1U;
        if (buf->tail >= buf->size) {
            buf->tail = 0U;
        }
    }
    return count;
}
"""


def run_cmd(cmd: list[str], desc: str) -> None:
    res = subprocess.run(cmd, text=True, capture_output=True)
    if res.returncode != 0:
        print(f"ERROR [{desc}]: {' '.join(cmd)}", file=sys.stderr)
        print(res.stderr.strip(), file=sys.stderr)
        sys.exit(res.returncode)


def build_til(
    zeus_bin: Path,
    out_path: Path,
    name: str,
    header_path: Path,
    arch: str,
    bits: int,
    fmt: str,
    conv: str | None = None,
) -> None:
    cmd = [
        str(zeus_bin),
        "pack",
        "build-til",
        "--arch",
        arch,
        "--bits",
        str(bits),
        "--format",
        fmt,
        "--name",
        name,
        "--output",
        str(out_path),
        "--force",
    ]
    if conv:
        cmd.extend(["--convention", conv])
    cmd.append(str(header_path))
    run_cmd(cmd, f"build-til {name}")
    sz = out_path.stat().st_size
    print(f"  [ztil]     {out_path.name:<32} {sz:>8} B  ({name})")


def build_sigpack(
    zeus_bin: Path, out_path: Path, archive_paths: Path | list[Path], header_path: Path
) -> None:
    paths = archive_paths if isinstance(archive_paths, list) else [archive_paths]
    existing = [p for p in paths if p.is_file()]
    if not existing:
        print(f"  [skip]     {out_path.name:<32} (missing {paths[0] if paths else out_path})")
        return
    if out_path.exists():
        out_path.unlink()
    cmd = [
        str(zeus_bin),
        "siggen",
        *[str(p) for p in existing],
        "--header",
        str(header_path),
        "--output",
        str(out_path),
    ]
    res = subprocess.run(cmd, text=True, capture_output=True)
    if res.returncode != 0:
        print(f"  [warn]     siggen failed for {out_path.name}: {res.stderr.strip()[:200]}", file=sys.stderr)
        return
    sz = out_path.stat().st_size
    names = ", ".join(p.name for p in existing)
    print(f"  [zsigpack] {out_path.name:<32} {sz:>8} B  (from {names})")


def build_freertos_archive(
    tmp: Path, freertos_src: Path | None, gcc: str, ar: str
) -> Path | None:
    objs: list[Path] = []
    common_flags = ["-mcpu=cortex-m4", "-mthumb", "-ffreestanding", "-fno-builtin"]
    if freertos_src and (freertos_src / "list.c").is_file() and (freertos_src / "include").is_dir():
        profiles = [
            ("full", MINIMAL_FREERTOS_CONFIG_H),
            ("dyn", DYN_FREERTOS_CONFIG_H),
        ]
        port_inc = freertos_src / "portable" / "GCC" / "ARM_CM4F"
        src_files = [
            freertos_src / "list.c",
            freertos_src / "queue.c",
            freertos_src / "tasks.c",
            freertos_src / "timers.c",
            freertos_src / "event_groups.c",
            freertos_src / "stream_buffer.c",
            freertos_src / "portable" / "MemMang" / "heap_4.c",
        ]
        if (port_inc / "port.c").is_file():
            src_files.append(port_inc / "port.c")
        variants = [
            ("os_hard", ["-Os", "-mfpu=fpv4-sp-d16", "-mfloat-abi=hard"]),
            ("o2_hard", ["-O2", "-mfpu=fpv4-sp-d16", "-mfloat-abi=hard"]),
            ("o1_hard", ["-O1", "-mfpu=fpv4-sp-d16", "-mfloat-abi=hard"]),
            ("os_soft", ["-Os", "-mfloat-abi=soft"]),
            ("o2_soft", ["-O2", "-mfloat-abi=soft"]),
            ("o1_soft", ["-O1", "-mfloat-abi=soft"]),
        ]
        for pname, pcfg in profiles:
            cfg_dir = tmp / f"freertos_cfg_{pname}"
            cfg_dir.mkdir(exist_ok=True)
            (cfg_dir / "FreeRTOSConfig.h").write_text(pcfg)
            for tag, vflags in variants:
                # port.c requires FPU flags matching ARM_CM4F; skip port.c on soft float
                for sf in src_files:
                    if not sf.is_file():
                        continue
                    if sf.name == "port.c" and "soft" in tag:
                        continue
                    if pname == "dyn" and sf.name == "timers.c":
                        continue
                    inc_dir = port_inc if "soft" not in tag else (freertos_src / "portable" / "GCC" / "ARM_CM3")
                    obj = tmp / f"fr_{pname}_{tag}_{sf.stem}.o"
                    cmd = [
                        gcc,
                        *common_flags,
                        *vflags,
                        f"-I{cfg_dir}",
                        f"-I{freertos_src / 'include'}",
                        f"-I{inc_dir}",
                        "-c",
                        str(sf),
                        "-o",
                        str(obj),
                    ]
                    res = subprocess.run(cmd, text=True, capture_output=True)
                    if res.returncode == 0 and obj.is_file():
                        objs.append(obj)
                    else:
                        print(f"  [warn]     skip {sf.name} ({pname}/{tag}): {res.stderr.strip().splitlines()[-1] if res.stderr.strip() else 'compile error'}", file=sys.stderr)
    else:
        src = tmp / "freertos_ref.c"
        src.write_text(FREERTOS_REF_C)
        for tag, opt in [("os", "-Os"), ("o2", "-O2")]:
            obj = tmp / f"freertos_ref_{tag}.o"
            res = subprocess.run([gcc, *common_flags, opt, "-c", str(src), "-o", str(obj)], text=True, capture_output=True)
            if res.returncode == 0 and obj.is_file():
                objs.append(obj)
    if not objs:
        return None
    archive = tmp / "libfreertos_cm4.a"
    run_cmd([ar, "rcs", str(archive), *[str(o) for o in objs]], "ar libfreertos_cm4.a")
    return archive


def build_zephyr_archive(
    tmp: Path, zephyr_src: Path | None, gcc: str, ar: str
) -> Path | None:
    objs: list[Path] = []
    common_flags = ["-mcpu=cortex-m4", "-mthumb", "-ffreestanding", "-fno-builtin"]
    # When a Zephyr source tree is not supplied, compile the standalone core primitive reference.
    if zephyr_src and (zephyr_src / "lib" / "utils" / "ring_buffer.c").is_file():
        rb = zephyr_src / "lib" / "utils" / "ring_buffer.c"
        for tag, opt in [("os", "-Os"), ("o2", "-O2")]:
            obj = tmp / f"zephyr_rb_{tag}.o"
            res = subprocess.run(
                [gcc, *common_flags, opt, f"-I{zephyr_src / 'include'}", "-c", str(rb), "-o", str(obj)],
                text=True,
                capture_output=True,
            )
            if res.returncode == 0 and obj.is_file():
                objs.append(obj)
    src = tmp / "zephyr_ref.c"
    src.write_text(ZEPHYR_REF_C)
    for tag, opt in [("os", "-Os"), ("o2", "-O2")]:
        obj = tmp / f"zephyr_ref_{tag}.o"
        res = subprocess.run([gcc, *common_flags, opt, "-c", str(src), "-o", str(obj)], text=True, capture_output=True)
        if res.returncode == 0 and obj.is_file():
            objs.append(obj)
    if not objs:
        return None
    archive = tmp / "libzephyr_cm4.a"
    run_cmd([ar, "rcs", str(archive), *[str(o) for o in objs]], "ar libzephyr_cm4.a")
    return archive


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Hand of Zeus .ztil + .zsigpack packs")
    parser.add_argument(
        "--zeus-bin",
        type=Path,
        default=Path("target/release/zeus-headless"),
        help="Path to zeus-headless binary",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path.home() / ".local" / "share" / "zeus" / "packs",
        help="Destination packs directory",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Remove existing pack files in out-dir before generating",
    )
    parser.add_argument(
        "--skip-sigpacks",
        action="store_true",
        help="Skip building .zsigpack files from host static archives",
    )
    parser.add_argument(
        "--ecosystems",
        nargs="+",
        default=None,
        help="Subset of ecosystems to build (glibc musl posix win32 msvc_crt openssl zlib freertos zephyr)",
    )
    parser.add_argument(
        "--freertos-src",
        type=Path,
        default=None,
        help="Optional path to FreeRTOS kernel source tree for Cortex-M4 Thumb .zsigpack generation",
    )
    parser.add_argument(
        "--zephyr-src",
        type=Path,
        default=None,
        help="Optional path to Zephyr source tree for Cortex-M4 Thumb .zsigpack generation",
    )
    parser.add_argument(
        "--esp32-freertos-lib",
        type=Path,
        nargs="+",
        default=None,
        help="Optional path(s) to prebuilt ESP32 Xtensa libfreertos.a archive(s) for .zsigpack generation",
    )
    args = parser.parse_args()

    want = {e.lower() for e in args.ecosystems} if args.ecosystems else {
        "glibc", "musl", "posix", "win32", "msvc_crt", "openssl", "zlib", "freertos", "zephyr"
    }

    zeus_bin = args.zeus_bin.resolve()
    if not zeus_bin.is_file():
        sys.exit(f"zeus-headless binary not found: {zeus_bin}")

    out_dir = args.out_dir.expanduser().resolve()
    if args.clean and out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"Generating packs using {zeus_bin} -> {out_dir}")

    with tempfile.TemporaryDirectory(prefix="zeus_pack_gen_") as td:
        tmp = Path(td)
        headers = {
            "posix": tmp / "posix.h",
            "glibc": tmp / "glibc.h",
            "musl": tmp / "musl.h",
            "win32": tmp / "win32.h",
            "msvc_crt": tmp / "msvc_crt.h",
            "openssl": tmp / "openssl.h",
            "zlib": tmp / "zlib.h",
            "freertos": tmp / "freertos.h",
            "zephyr": tmp / "zephyr.h",
        }
        headers["posix"].write_text(POSIX_HEADER)
        headers["glibc"].write_text(GLIBC_HEADER)
        headers["musl"].write_text(MUSL_HEADER)
        headers["win32"].write_text(WIN32_HEADER)
        headers["msvc_crt"].write_text(MSVC_CRT_HEADER)
        headers["openssl"].write_text(OPENSSL_HEADER)
        headers["zlib"].write_text(ZLIB_HEADER)
        headers["freertos"].write_text(FREERTOS_HEADER)
        headers["zephyr"].write_text(ZEPHYR_HEADER)

        # 1. glibc
        if "glibc" in want:
            build_til(zeus_bin, out_dir / "glibc_elf_x86_64.ztil", "glibc-elf-x86_64", headers["glibc"], "x86_64", 64, "ELF")
            build_til(zeus_bin, out_dir / "glibc_elf_i386.ztil", "glibc-elf-i386", headers["glibc"], "x86", 32, "ELF", "cdecl")
            build_til(zeus_bin, out_dir / "glibc_elf_arm64.ztil", "glibc-elf-arm64", headers["glibc"], "arm64", 64, "ELF")
            build_til(zeus_bin, out_dir / "glibc_elf_armv7.ztil", "glibc-elf-armv7", headers["glibc"], "arm", 32, "ELF")

        # 2. musl
        if "musl" in want:
            build_til(zeus_bin, out_dir / "musl_elf_x86_64.ztil", "musl-elf-x86_64", headers["musl"], "x86_64", 64, "ELF")
            build_til(zeus_bin, out_dir / "musl_elf_i386.ztil", "musl-elf-i386", headers["musl"], "x86", 32, "ELF", "cdecl")
            build_til(zeus_bin, out_dir / "musl_elf_armv7.ztil", "musl-elf-armv7", headers["musl"], "arm", 32, "ELF")

        # 3. POSIX
        if "posix" in want:
            build_til(zeus_bin, out_dir / "posix_elf_x86_64.ztil", "posix-elf-x86_64", headers["posix"], "x86_64", 64, "ELF")
            build_til(zeus_bin, out_dir / "posix_elf_i386.ztil", "posix-elf-i386", headers["posix"], "x86", 32, "ELF", "cdecl")
            build_til(zeus_bin, out_dir / "posix_elf_arm64.ztil", "posix-elf-arm64", headers["posix"], "arm64", 64, "ELF")
            build_til(zeus_bin, out_dir / "posix_elf_armv7.ztil", "posix-elf-armv7", headers["posix"], "arm", 32, "ELF")

        # 4. Win32 SDK
        if "win32" in want:
            build_til(zeus_bin, out_dir / "win32_sdk_pe_x86_64.ztil", "win32-sdk-pe-x86_64", headers["win32"], "x86_64", 64, "PE")
            build_til(zeus_bin, out_dir / "win32_sdk_pe_x86.ztil", "win32-sdk-pe-x86", headers["win32"], "x86", 32, "PE", "stdcall")
            build_til(zeus_bin, out_dir / "win32_sdk_pe_arm64.ztil", "win32-sdk-pe-arm64", headers["win32"], "arm64", 64, "PE")

        # 5. MSVC CRT
        if "msvc_crt" in want:
            build_til(zeus_bin, out_dir / "msvc_crt_pe_x86_64.ztil", "msvc-crt-pe-x86_64", headers["msvc_crt"], "x86_64", 64, "PE")
            build_til(zeus_bin, out_dir / "msvc_crt_pe_x86.ztil", "msvc-crt-pe-x86", headers["msvc_crt"], "x86", 32, "PE", "cdecl")
            build_til(zeus_bin, out_dir / "msvc_crt_pe_arm64.ztil", "msvc-crt-pe-arm64", headers["msvc_crt"], "arm64", 64, "PE")

        # 6. OpenSSL
        if "openssl" in want:
            build_til(zeus_bin, out_dir / "openssl_elf_x86_64.ztil", "openssl-elf-x86_64", headers["openssl"], "x86_64", 64, "ELF")
            build_til(zeus_bin, out_dir / "openssl_elf_i386.ztil", "openssl-elf-i386", headers["openssl"], "x86", 32, "ELF", "cdecl")
            build_til(zeus_bin, out_dir / "openssl_pe_x86_64.ztil", "openssl-pe-x86_64", headers["openssl"], "x86_64", 64, "PE")

        # 7. zlib
        if "zlib" in want:
            build_til(zeus_bin, out_dir / "zlib_elf_x86_64.ztil", "zlib-elf-x86_64", headers["zlib"], "x86_64", 64, "ELF")
            build_til(zeus_bin, out_dir / "zlib_elf_i386.ztil", "zlib-elf-i386", headers["zlib"], "x86", 32, "ELF", "cdecl")
            build_til(zeus_bin, out_dir / "zlib_elf_armv7.ztil", "zlib-elf-armv7", headers["zlib"], "arm", 32, "ELF")
            build_til(zeus_bin, out_dir / "zlib_pe_x86_64.ztil", "zlib-pe-x86_64", headers["zlib"], "x86_64", 64, "PE")

        # 8. FreeRTOS
        if "freertos" in want:
            build_til(zeus_bin, out_dir / "freertos_thumb.ztil", "freertos-thumb", headers["freertos"], "thumb", 32, "*", "aapcs32")
            build_til(zeus_bin, out_dir / "freertos_armv7.ztil", "freertos-armv7", headers["freertos"], "arm", 32, "*", "aapcs32")
            build_til(zeus_bin, out_dir / "freertos_xtensa.ztil", "freertos-xtensa", headers["freertos"], "xtensa", 32, "*", "any")
            build_til(zeus_bin, out_dir / "freertos_riscv32.ztil", "freertos-riscv32", headers["freertos"], "riscv32", 32, "*", "any")

        # 9. Zephyr
        if "zephyr" in want:
            build_til(zeus_bin, out_dir / "zephyr_thumb.ztil", "zephyr-thumb", headers["zephyr"], "thumb", 32, "*", "aapcs32")
            build_til(zeus_bin, out_dir / "zephyr_armv7.ztil", "zephyr-armv7", headers["zephyr"], "arm", 32, "*", "aapcs32")
            build_til(zeus_bin, out_dir / "zephyr_xtensa.ztil", "zephyr-xtensa", headers["zephyr"], "xtensa", 32, "*", "any")
            build_til(zeus_bin, out_dir / "zephyr_riscv32.ztil", "zephyr-riscv32", headers["zephyr"], "riscv32", 32, "*", "any")

        if not args.skip_sigpacks:
            libdir = Path("/usr/lib/x86_64-linux-gnu")
            if "zlib" in want:
                build_sigpack(zeus_bin, out_dir / "zlib_elf_x86_64.zsigpack", libdir / "libz.a", headers["zlib"])
            if "openssl" in want:
                build_sigpack(zeus_bin, out_dir / "openssl_elf_x86_64.zsigpack", libdir / "libcrypto.a", headers["openssl"])
            if "glibc" in want:
                build_sigpack(zeus_bin, out_dir / "glibc_elf_x86_64.zsigpack", libdir / "libc.a", headers["glibc"])
                lib32 = Path("/usr/lib32")
                glibc_i386_src = lib32 / "libc.a" if (lib32 / "libc.a").is_file() else lib32 / "libc.so.6"
                build_sigpack(zeus_bin, out_dir / "glibc_elf_i386.zsigpack", glibc_i386_src, headers["glibc"])
                libm_i386_src = lib32 / "libm.a" if (lib32 / "libm.a").is_file() else lib32 / "libm.so.6"
                build_sigpack(zeus_bin, out_dir / "libm_elf_i386.zsigpack", libm_i386_src, headers["glibc"])

            arm_gcc = shutil.which("arm-none-eabi-gcc")
            arm_ar = shutil.which("arm-none-eabi-ar")
            if arm_gcc and arm_ar:
                if "freertos" in want:
                    fr_src = args.freertos_src.resolve() if args.freertos_src else None
                    fr_ar = build_freertos_archive(tmp, fr_src, arm_gcc, arm_ar)
                    if fr_ar:
                        build_sigpack(zeus_bin, out_dir / "freertos_cortexm4_thumb.zsigpack", fr_ar, headers["freertos"])
                if "zephyr" in want:
                    zp_src = args.zephyr_src.resolve() if args.zephyr_src else None
                    zp_ar = build_zephyr_archive(tmp, zp_src, arm_gcc, arm_ar)
                    if zp_ar:
                        build_sigpack(zeus_bin, out_dir / "zephyr_cortexm4_thumb.zsigpack", zp_ar, headers["zephyr"])
            elif "freertos" in want or "zephyr" in want:
                print("  [skip]     freertos/zephyr Cortex-M4 .zsigpack (arm-none-eabi-gcc/ar not found)")

            if "freertos" in want and args.esp32_freertos_lib:
                build_sigpack(
                    zeus_bin,
                    out_dir / "freertos_esp32_xtensa.zsigpack",
                    [p.resolve() for p in args.esp32_freertos_lib],
                    headers["freertos"],
                )

    print(f"Done. Packs in {out_dir}: {len(list(out_dir.iterdir()))} files")


if __name__ == "__main__":
    main()
