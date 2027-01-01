//! Built-in standard C, POSIX, Linux, Apple/Darwin, Win32, WASI, and Rust runtime prototypes and core structs.

use crate::{
    CallingConvention, FunctionSignature, TypeKind, TypeLibrary, parser::parse_c_declarations,
};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const STDLIB_DECLS: &str = r#"
/* =========================================================================
 * Core POSIX / Linux / Darwin / Win32 Types
 * ========================================================================= */
typedef struct FILE {
    int _flags;
    char *_IO_read_ptr;
    char *_IO_read_end;
    char *_IO_read_base;
    char *_IO_write_base;
    char *_IO_write_ptr;
    char *_IO_write_end;
    char *_IO_buf_base;
    char *_IO_buf_end;
    void *_chain;
    int _fileno;
} FILE;

typedef struct timespec {
    long tv_sec;
    long tv_nsec;
} timespec;

typedef struct timeval {
    long tv_sec;
    long tv_usec;
} timeval;

typedef struct tm {
    int tm_sec;
    int tm_min;
    int tm_hour;
    int tm_mday;
    int tm_mon;
    int tm_year;
    int tm_wday;
    int tm_yday;
    int tm_isdst;
    long tm_gmtoff;
    const char *tm_zone;
} tm;

typedef struct stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint64_t st_nlink;
    uint32_t st_mode;
    uint32_t st_uid;
    uint32_t st_gid;
    int _pad0;
    uint64_t st_rdev;
    int64_t st_size;
    int64_t st_blksize;
    int64_t st_blocks;
    struct timespec st_atim;
    struct timespec st_mtim;
    struct timespec st_ctim;
} stat;

typedef struct sockaddr {
    uint16_t sa_family;
    char sa_data[14];
} sockaddr;

typedef struct sockaddr_in {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t sin_zero[8];
} sockaddr_in;

typedef struct sockaddr_in6 {
    uint16_t sin6_family;
    uint16_t sin6_port;
    uint32_t sin6_flowinfo;
    uint8_t sin6_addr[16];
    uint32_t sin6_scope_id;
} sockaddr_in6;

typedef struct iovec {
    void *iov_base;
    size_t iov_len;
} iovec;

typedef struct pollfd {
    int fd;
    short events;
    short revents;
} pollfd;

typedef struct sigaction {
    void *sa_handler;
    uint64_t sa_mask[16];
    int sa_flags;
    void (*sa_restorer)(void);
} sigaction;

typedef struct rlimit {
    uint64_t rlim_cur;
    uint64_t rlim_max;
} rlimit;

typedef struct addrinfo {
    int ai_flags;
    int ai_family;
    int ai_socktype;
    int ai_protocol;
    uint32_t ai_addrlen;
    struct sockaddr *ai_addr;
    char *ai_canonname;
    struct addrinfo *ai_next;
} addrinfo;

typedef struct utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
} utsname;

typedef struct dirent {
    uint64_t d_ino;
    int64_t d_off;
    uint16_t d_reclen;
    uint8_t d_type;
    char d_name[256];
} dirent;

typedef struct epoll_event {
    uint32_t events;
    uint64_t data;
} epoll_event;

typedef struct kevent {
    uintptr_t ident;
    int16_t filter;
    uint16_t flags;
    uint32_t fflags;
    intptr_t data;
    void *udata;
} kevent;

typedef struct pthread_attr_t {
    uint64_t __align;
    uint8_t __size[48];
} pthread_attr_t;

typedef struct pthread_mutex_t {
    uint64_t __align;
    uint8_t __size[32];
} pthread_mutex_t;

typedef struct pthread_cond_t {
    uint64_t __align;
    uint8_t __size[40];
} pthread_cond_t;

/* Win32 Core Structs */
typedef struct GUID {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t Data4[8];
} GUID;

typedef struct FILETIME {
    uint32_t dwLowDateTime;
    uint32_t dwHighDateTime;
} FILETIME;

typedef struct SYSTEMTIME {
    uint16_t wYear;
    uint16_t wMonth;
    uint16_t wDayOfWeek;
    uint16_t wDay;
    uint16_t wHour;
    uint16_t wMinute;
    uint16_t wSecond;
    uint16_t wMilliseconds;
} SYSTEMTIME;

typedef struct LARGE_INTEGER {
    int64_t QuadPart;
} LARGE_INTEGER;

typedef struct OVERLAPPED {
    uintptr_t Internal;
    uintptr_t InternalHigh;
    uint32_t Offset;
    uint32_t OffsetHigh;
    void *hEvent;
} OVERLAPPED, *LPOVERLAPPED;

typedef struct SECURITY_ATTRIBUTES {
    uint32_t nLength;
    void *lpSecurityDescriptor;
    int bInheritHandle;
} SECURITY_ATTRIBUTES, *LPSECURITY_ATTRIBUTES;

typedef struct STARTUPINFOA {
    uint32_t cb;
    char *lpReserved;
    char *lpDesktop;
    char *lpTitle;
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
    void *hStdInput;
    void *hStdOutput;
    void *hStdError;
} STARTUPINFOA, *LPSTARTUPINFOA;

typedef struct STARTUPINFOW {
    uint32_t cb;
    uint16_t *lpReserved;
    uint16_t *lpDesktop;
    uint16_t *lpTitle;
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
    void *hStdInput;
    void *hStdOutput;
    void *hStdError;
} STARTUPINFOW, *LPSTARTUPINFOW;

typedef struct PROCESS_INFORMATION {
    void *hProcess;
    void *hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
} PROCESS_INFORMATION, *LPPROCESS_INFORMATION;

typedef struct MEMORY_BASIC_INFORMATION {
    void *BaseAddress;
    void *AllocationBase;
    uint32_t AllocationProtect;
    uint16_t PartitionId;
    size_t RegionSize;
    uint32_t State;
    uint32_t Protect;
    uint32_t Type;
} MEMORY_BASIC_INFORMATION, *PMEMORY_BASIC_INFORMATION;

typedef struct CRITICAL_SECTION {
    void *DebugInfo;
    int32_t LockCount;
    int32_t RecursionCount;
    void *OwningThread;
    void *LockSemaphore;
    uintptr_t SpinCount;
} CRITICAL_SECTION, *LPCRITICAL_SECTION;

typedef struct UNICODE_STRING {
    uint16_t Length;
    uint16_t MaximumLength;
    uint16_t *Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

typedef struct WIN32_FIND_DATAA {
    uint32_t dwFileAttributes;
    struct FILETIME ftCreationTime;
    struct FILETIME ftLastAccessTime;
    struct FILETIME ftLastWriteTime;
    uint32_t nFileSizeHigh;
    uint32_t nFileSizeLow;
    uint32_t dwReserved0;
    uint32_t dwReserved1;
    char cFileName[260];
    char cAlternateFileName[14];
} WIN32_FIND_DATAA, *LPWIN32_FIND_DATAA;

typedef struct WIN32_FIND_DATAW {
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
} WIN32_FIND_DATAW, *LPWIN32_FIND_DATAW;

typedef struct WSADATA {
    uint16_t wVersion;
    uint16_t wHighVersion;
    uint16_t iMaxSockets;
    uint16_t iMaxUdpDg;
    char *lpVendorInfo;
    char szDescription[257];
    char szSystemStatus[129];
} WSADATA, *LPWSADATA;

/* =========================================================================
 * C Standard Library: Locale, Environment, Options, Formatting, Stdio
 * ========================================================================= */
char *setlocale(int category, const char *locale);
int compat_mode(const char *function, const char *mode);
int isatty(int fd);
char *getenv(const char *name);
char *secure_getenv(const char *name);
char **rl_completion_matches(const char *text, void *entry_func);
int setenv(const char *name, const char *value, int overwrite);
int unsetenv(const char *name);
int putenv(char *string);
int ioctl(int fd, unsigned long request, ...);
int fcntl(int fd, int cmd, ...);
long long strtonum(const char *numstr, long long minval, long long maxval, const char **errstrp);
int getopt(int argc, char *const argv[], const char *optstring);
int getopt_long(int argc, char *const argv[], const char *optstring, const void *longopts, int *longindex);
int getopt_long_only(int argc, char *const argv[], const char *optstring, const void *longopts, int *longindex);

int printf(const char *format, ...);
int fprintf(FILE *stream, const char *format, ...);
int dprintf(int fd, const char *format, ...);
int sprintf(char *str, const char *format, ...);
int snprintf(char *str, size_t size, const char *format, ...);
int asprintf(char **strp, const char *fmt, ...);
int sscanf(const char *str, const char *format, ...);
int fscanf(FILE *stream, const char *format, ...);
int scanf(const char *format, ...);
int __printf_chk(int flag, const char *format, ...);
int __fprintf_chk(FILE *stream, int flag, const char *format, ...);
int __sprintf_chk(char *str, int flag, size_t strlen, const char *format, ...);
int __snprintf_chk(char *str, size_t maxlen, int flag, size_t strlen, const char *format, ...);
int __vsnprintf_chk(char *s, size_t maxlen, int flag, size_t slen, const char *format, void *ap);
int __vprintf_chk(int flag, const char *format, void *ap);
int __vfprintf_chk(FILE *stream, int flag, const char *format, void *ap);
int __vsprintf_chk(char *s, int flag, size_t slen, const char *format, void *ap);
int __asprintf_chk(char **result_ptr, int flag, const char *format, ...);
int __vasprintf_chk(char **result_ptr, int flag, const char *format, void *ap);
int __dprintf_chk(int fd, int flag, const char *format, ...);
int __vdprintf_chk(int fd, int flag, const char *format, void *ap);
size_t __fread_chk(void *ptr, size_t ptrlen, size_t size, size_t nmemb, FILE *stream);
char *__fgets_chk(char *s, size_t size, int n, FILE *stream);
int vprintf(const char *format, void *ap);
int vfprintf(FILE *stream, const char *format, void *ap);
int vsprintf(char *str, const char *format, void *ap);
int vsnprintf(char *str, size_t size, const char *format, void *ap);
int vasprintf(char **strp, const char *fmt, void *ap);
int puts(const char *s);
int fputs(const char *s, FILE *stream);
int putchar(int c);
int fputc(int c, FILE *stream);
int putc(int c, FILE *stream);
int getchar(void);
int fgetc(FILE *stream);
int getc(FILE *stream);
int ungetc(int c, FILE *stream);
int fflush(FILE *stream);
int feof(FILE *stream);
int ferror(FILE *stream);
void clearerr(FILE *stream);
int fileno(FILE *stream);
void perror(const char *s);

FILE *fopen(const char *path, const char *mode);
FILE *fdopen(int fd, const char *mode);
FILE *freopen(const char *path, const char *mode, FILE *stream);
FILE *popen(const char *command, const char *type);
int pclose(FILE *stream);
int fclose(FILE *stream);
size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream);
size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream);
char *fgets(char *str, int size, FILE *stream);
ssize_t getline(char **lineptr, size_t *n, FILE *stream);
ssize_t getdelim(char **lineptr, size_t *n, int delim, FILE *stream);
int fseek(FILE *stream, long offset, int whence);
int fseeko(FILE *stream, off_t offset, int whence);
long ftell(FILE *stream);
off_t ftello(FILE *stream);
void rewind(FILE *stream);
int setvbuf(FILE *stream, char *buf, int mode, size_t size);
int remove(const char *pathname);
int rename(const char *oldpath, const char *newpath);
FILE *tmpfile(void);

/* =========================================================================
 * Memory Allocation, Byte Ops, C++ Runtime, Rust/Compiler Helpers
 * ========================================================================= */
void *malloc(size_t size);
void *calloc(size_t nmemb, size_t size);
void *realloc(void *ptr, size_t size);
void *reallocarray(void *ptr, size_t nmemb, size_t size);
void free(void *ptr);
int posix_memalign(void **memptr, size_t alignment, size_t size);
void *aligned_alloc(size_t alignment, size_t size);
void *memalign(size_t alignment, size_t size);
void *memcpy(void *dst, const void *src, size_t n);
void *mempcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *b, int c, size_t len);
void explicit_bzero(void *s, size_t n);
void bzero(void *s, size_t n);
void __bzero(void *s, size_t n);
void *__memcpy_chk(void *dst, const void *src, size_t n, size_t dstlen);
void *__mempcpy_chk(void *dst, const void *src, size_t n, size_t dstlen);
void *__memmove_chk(void *dst, const void *src, size_t n, size_t dstlen);
void *__memset_chk(void *dst, int c, size_t len, size_t dstlen);
void __explicit_bzero_chk(void *s, size_t n, size_t slen);
int memcmp(const void *s1, const void *s2, size_t n);
int bcmp(const void *s1, const void *s2, size_t n);
void *memchr(const void *s, int c, size_t n);
void *memrchr(const void *s, int c, size_t n);
void *memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen);
void *__cxa_allocate_exception(size_t thrown_size);
void __cxa_throw(void *thrown_exception, void *tinfo, void (*dest)(void *));
void *__cxa_begin_catch(void *exception_object);
void __cxa_end_catch(void);
void __cxa_rethrow(void);
int __cxa_guard_acquire(uint64_t *guard_object);
void __cxa_guard_release(uint64_t *guard_object);
void __cxa_guard_abort(uint64_t *guard_object);
void __cxa_bad_cast(void);
void __cxa_bad_typeid(void);
void *__dynamic_cast(const void *sub, const void *src, const void *dst, ptrdiff_t src2dst_offset);
int __cxa_atexit(void (*func)(void *), void *arg, void *dso_handle);
void __cxa_pure_virtual(void);
void __stack_chk_fail(void);
int *__errno_location(void);
int *__error(void);
void _Unwind_Resume(void *exception_object);

/* =========================================================================
 * String & Character Functions
 * ========================================================================= */
size_t strlen(const char *s);
size_t strnlen(const char *s, size_t maxlen);
int strcmp(const char *s1, const char *s2);
int strncmp(const char *s1, const char *s2, size_t n);
int strcasecmp(const char *s1, const char *s2);
int strncasecmp(const char *s1, const char *s2, size_t n);
int strcoll(const char *s1, const char *s2);
char *strcpy(char *dst, const char *src);
char *strncpy(char *dst, const char *src, size_t len);
char *stpcpy(char *dst, const char *src);
char *stpncpy(char *dst, const char *src, size_t n);
size_t strlcpy(char *dst, const char *src, size_t dstsize);
size_t strlcat(char *dst, const char *src, size_t dstsize);
char *__strcpy_chk(char *dst, const char *src, size_t dstlen);
char *__strncpy_chk(char *dst, const char *src, size_t len, size_t dstlen);
char *__stpcpy_chk(char *dst, const char *src, size_t dstlen);
char *__stpncpy_chk(char *dst, const char *src, size_t n, size_t dstlen);
char *__strcat_chk(char *dst, const char *src, size_t dstlen);
char *__strncat_chk(char *dst, const char *src, size_t n, size_t dstlen);
size_t __strlcpy_chk(char *dst, const char *src, size_t dstsize, size_t dstlen);
size_t __strlcat_chk(char *dst, const char *src, size_t dstsize, size_t dstlen);
char *strcat(char *s, const char *append);
char *strncat(char *dst, const char *src, size_t n);
char *strchr(const char *s, int c);
char *strrchr(const char *s, int c);
char *strchrnul(const char *s, int c);
char *strstr(const char *haystack, const char *needle);
char *strcasestr(const char *haystack, const char *needle);
char *strpbrk(const char *s, const char *accept);
size_t strspn(const char *s, const char *accept);
size_t strcspn(const char *s, const char *reject);
char *strtok(char *str, const char *delim);
char *strtok_r(char *str, const char *delim, char **saveptr);
char *strsep(char **stringp, const char *delim);
char *strdup(const char *s1);
char *strndup(const char *s1, size_t n);
char *strerror(int errnum);
int strerror_r(int errnum, char *buf, size_t buflen);
size_t wcslen(const uint16_t *s);
int wcscmp(const uint16_t *s1, const uint16_t *s2);
int _wcsicmp(const uint16_t *s1, const uint16_t *s2);
int isalnum(int c);
int isalpha(int c);
int isdigit(int c);
int isxdigit(int c);
int isspace(int c);
int isupper(int c);
int islower(int c);
int isprint(int c);
int toupper(int c);
int tolower(int c);

int atoi(const char *str);
long atol(const char *str);
long long atoll(const char *str);
double atof(const char *str);
long strtol(const char *nptr, char **endptr, int base);
unsigned long strtoul(const char *nptr, char **endptr, int base);
long long strtoll(const char *nptr, char **endptr, int base);
unsigned long long strtoull(const char *nptr, char **endptr, int base);
double strtod(const char *nptr, char **endptr);
float strtof(const char *nptr, char **endptr);
int rand(void);
void srand(unsigned int seed);
uint32_t arc4random(void);
uint32_t arc4random_uniform(uint32_t upper_bound);
void arc4random_buf(void *buf, size_t nbytes);

/* =========================================================================
 * POSIX / Linux / BSD Filesystem, Process, Time, Signals, Sockets, Threads
 * ========================================================================= */
int open(const char *path, int oflag, ...);
int open64(const char *path, int oflag, ...);
int openat(int dirfd, const char *pathname, int flags, ...);
int creat(const char *pathname, uint32_t mode);
int close(int fd);
int dup(int oldfd);
int dup2(int oldfd, int newfd);
int dup3(int oldfd, int newfd, int flags);
int pipe(int pipefd[2]);
int pipe2(int pipefd[2], int flags);
ssize_t read(int fd, void *buf, size_t nbyte);
ssize_t write(int fd, const void *buf, size_t nbyte);
ssize_t pread(int fd, void *buf, size_t count, off_t offset);
ssize_t pwrite(int fd, const void *buf, size_t count, off_t offset);
ssize_t readv(int fd, const struct iovec *iov, int iovcnt);
ssize_t writev(int fd, const struct iovec *iov, int iovcnt);
off_t lseek(int fd, off_t offset, int whence);
int fsync(int fd);
int fdatasync(int fd);
int ftruncate(int fd, off_t length);
int truncate(const char *path, off_t length);
int stat(const char *path, struct stat *buf);
int lstat(const char *path, struct stat *buf);
int fstat(int fd, struct stat *buf);
int fstatat(int dirfd, const char *pathname, struct stat *statbuf, int flags);
int access(const char *pathname, int mode);
int chmod(const char *pathname, uint32_t mode);
int fchmod(int fd, uint32_t mode);
int chown(const char *pathname, uint32_t owner, uint32_t group);
int mkdir(const char *pathname, uint32_t mode);
int rmdir(const char *pathname);
int unlink(const char *pathname);
int unlinkat(int dirfd, const char *pathname, int flags);
int symlink(const char *target, const char *linkpath);
ssize_t readlink(const char *pathname, char *buf, size_t bufsiz);
char *getcwd(char *buf, size_t size);
int chdir(const char *path);
void *opendir(const char *name);
void *fdopendir(int fd);
struct dirent *readdir(void *dirp);
int closedir(void *dirp);
int umask(int mask);
int flock(int fd, int operation);

void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t offset);
int munmap(void *addr, size_t len);
int mprotect(void *addr, size_t len, int prot);
int msync(void *addr, size_t len, int flags);
int madvise(void *addr, size_t len, int advice);
void *sbrk(intptr_t increment);

void exit(int status);
void _exit(int status);
void _Exit(int status);
void abort(void);
int atexit(void (*function)(void));
int system(const char *command);
int setenv(const char *name, const char *value, int overwrite);
int unsetenv(const char *name);
int fork(void);
int vfork(void);
int execve(const char *pathname, char *const argv[], char *const envp[]);
int execvp(const char *file, char *const argv[]);
int execv(const char *pathname, char *const argv[]);
int execl(const char *pathname, const char *arg, ...);
int wait(int *wstatus);
int waitpid(int pid, int *wstatus, int options);
int getpid(void);
int getppid(void);
uint32_t getuid(void);
uint32_t geteuid(void);
uint32_t getgid(void);
uint32_t getegid(void);
int setuid(uint32_t uid);
int setgid(uint32_t gid);
int kill(int pid, int sig);
int raise(int sig);
int uname(struct utsname *buf);
int getrlimit(int resource, struct rlimit *rlim);
int setrlimit(int resource, const struct rlimit *rlim);
long sysconf(int name);
unsigned int sleep(unsigned int seconds);
int usleep(uint32_t usec);
int nanosleep(const struct timespec *req, struct timespec *rem);
int clock_gettime(int clockid, struct timespec *tp);
int gettimeofday(struct timeval *tv, void *tz);
int64_t time(int64_t *tloc);
struct tm *localtime(const int64_t *timep);
struct tm *localtime_r(const int64_t *timep, struct tm *result);
struct tm *gmtime(const int64_t *timep);
struct tm *gmtime_r(const int64_t *timep, struct tm *result);
size_t strftime(char *s, size_t max, const char *format, const struct tm *tm_val);

void err(int eval, const char *fmt, ...);
void errx(int eval, const char *fmt, ...);
void errc(int eval, int code, const char *fmt, ...);
void warn(const char *fmt, ...);
void warnx(const char *fmt, ...);
void warnc(int code, const char *fmt, ...);
void syslog(int priority, const char *format, ...);

void *signal(int sig, void *func);
int sigaction(int sig, const struct sigaction *act, struct sigaction *oact);
int sigemptyset(void *set);
int sigfillset(void *set);
int sigaddset(void *set, int signum);
int sigprocmask(int how, const void *set, void *oldset);

int pthread_create(void *thread, const struct pthread_attr_t *attr, void *(*start_routine)(void *), void *arg);
int pthread_join(uintptr_t thread, void **value_ptr);
int pthread_detach(uintptr_t thread);
uintptr_t pthread_self(void);
int pthread_mutex_init(struct pthread_mutex_t *mutex, const void *attr);
int pthread_mutex_destroy(struct pthread_mutex_t *mutex);
int pthread_mutex_lock(struct pthread_mutex_t *mutex);
int pthread_mutex_trylock(struct pthread_mutex_t *mutex);
int pthread_mutex_unlock(struct pthread_mutex_t *mutex);
int pthread_cond_init(struct pthread_cond_t *cond, const void *attr);
int pthread_cond_destroy(struct pthread_cond_t *cond);
int pthread_cond_wait(struct pthread_cond_t *cond, struct pthread_mutex_t *mutex);
int pthread_cond_timedwait(struct pthread_cond_t *cond, struct pthread_mutex_t *mutex, const struct timespec *abstime);
int pthread_cond_signal(struct pthread_cond_t *cond);
ssize_t __read_chk(int fd, void *buf, size_t nbytes, size_t buflen);
ssize_t __pread_chk(int fd, void *buf, size_t nbytes, off_t offset, size_t buflen);
ssize_t __recv_chk(int fd, void *buf, size_t n, size_t buflen, int flags);
ssize_t __recvfrom_chk(int fd, void *buf, size_t n, size_t buflen, int flags, struct sockaddr *addr, uint32_t *addrlen);
char *__getcwd_chk(char *buf, size_t size, size_t buflen);
ssize_t __readlink_chk(const char *path, char *buf, size_t len, size_t buflen);
char *__realpath_chk(const char *name, char *resolved, size_t resolvedlen);
int __poll_chk(struct pollfd *fds, size_t nfds, int timeout, size_t fdslen);
int __ppoll_chk(struct pollfd *fds, size_t nfds, const struct timespec *tmo_p, const void *sigmask, size_t fdslen);
void *getpwnam(const char *name);
void *getpwuid(uint32_t uid);
int pthread_cond_broadcast(struct pthread_cond_t *cond);
int pthread_once(void *once_control, void (*init_routine)(void));
int pthread_key_create(uint32_t *key, void (*destructor)(void *));
void *pthread_getspecific(uint32_t key);
int pthread_setspecific(uint32_t key, const void *value);

void *dlopen(const char *path, int mode);
void *dlsym(void *handle, const char *symbol);
int dlclose(void *handle);
char *dlerror(void);
void qsort(void *base, size_t nel, size_t width, int (*compar)(const void *, const void *));
void *bsearch(const void *key, const void *base, size_t nel, size_t width, int (*compar)(const void *, const void *));

int socket(int domain, int type, int protocol);
int socketpair(int domain, int type, int protocol, int sv[2]);
int connect(int sockfd, const struct sockaddr *addr, uint32_t addrlen);
int bind(int sockfd, const struct sockaddr *addr, uint32_t addrlen);
int listen(int sockfd, int backlog);
int accept(int sockfd, struct sockaddr *addr, uint32_t *addrlen);
int accept4(int sockfd, struct sockaddr *addr, uint32_t *addrlen, int flags);
int shutdown(int sockfd, int how);
int getsockopt(int sockfd, int level, int optname, void *optval, uint32_t *optlen);
int setsockopt(int sockfd, int level, int optname, const void *optval, uint32_t optlen);
int getsockname(int sockfd, struct sockaddr *addr, uint32_t *addrlen);
int getpeername(int sockfd, struct sockaddr *addr, uint32_t *addrlen);
ssize_t send(int sockfd, const void *buf, size_t len, int flags);
ssize_t recv(int sockfd, void *buf, size_t len, int flags);
ssize_t sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, uint32_t addrlen);
ssize_t recvfrom(int sockfd, void *buf, size_t len, int flags, struct sockaddr *src_addr, uint32_t *addrlen);
int select(int nfds, void *readfds, void *writefds, void *exceptfds, struct timeval *timeout);
int poll(struct pollfd *fds, uint64_t nfds, int timeout);
int epoll_create1(int flags);
int epoll_ctl(int epfd, int op, int fd, struct epoll_event *event);
int epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout);
int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res);
void freeaddrinfo(struct addrinfo *res);
const char *inet_ntop(int af, const void *src, char *dst, uint32_t size);
int inet_pton(int af, const char *src, void *dst);
uint32_t htonl(uint32_t hostlong);
uint16_t htons(uint16_t hostshort);
uint32_t ntohl(uint32_t netlong);
uint16_t ntohs(uint16_t netshort);

/* =========================================================================
 * Darwin / macOS / Objective-C / CoreFoundation / Security
 * ========================================================================= */
int kqueue(void);
int kevent(int kq, const struct kevent *changelist, int nchanges, struct kevent *eventlist, int nevents, const struct timespec *timeout);
int kevent64(int kq, const struct kevent *changelist, int nchanges, struct kevent *eventlist, int nevents, unsigned int flags, const struct timespec *timeout);
int sysctl(int *name, uint32_t namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen);
int sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen);
void error(int status, int errnum, const char *format, ...);
void error_at_line(int status, int errnum, const char *filename, unsigned int linenum, const char *format, ...);
int asprintf(char **strp, const char *fmt, ...);
int vasprintf(char **strp, const char *fmt, void *ap);
bool SDL_SetError(const char *fmt, ...);
int sqlite3_snprintf(int n, char *zBuf, const char *zFormat, ...);
char *sqlite3_mprintf(const char *zFormat, ...);
void sqlite3ErrorMsg(void *pParse, const char *zFormat, ...);
void ERR_set_error(int lib, int reason, const char *fmt, ...);
void ERR_put_error(int lib, int func, int reason, const char *file, int line);
void *objc_msgSend(void *self_obj, void *op, ...);
void *objc_retain(void *obj);
void objc_release(void *obj);
void *objc_autorelease(void *obj);
void *objc_autoreleasePoolPush(void);
void objc_autoreleasePoolPop(void *pool);
void *objc_alloc(void *cls);
void *objc_alloc_init(void *cls);
void dispatch_async(void *queue, void *block);
void dispatch_sync(void *queue, void *block);
void dispatch_once(void *predicate, void *block);
void *dispatch_queue_create(const char *label, void *attr);
void *dispatch_get_global_queue(long identifier, unsigned long flags);
void CFRelease(void *cf);
void *CFRetain(void *cf);
void *CFStringCreateWithCString(void *alloc, const char *cStr, uint32_t encoding);
const char *CFStringGetCStringPtr(void *theString, uint32_t encoding);
int SecRandomCopyBytes(void *rnd, size_t count, void *bytes);
int CCCrypt(uint32_t op, uint32_t alg, uint32_t options, const void *key, size_t keyLength, const void *iv, const void *dataIn, size_t dataInLength, void *dataOut, size_t dataOutAvailable, size_t *dataOutMoved);

/* =========================================================================
 * Win32 Kernel32 / Advapi32 / User32 / Ws2_32 / WinHTTP / Ntdll APIs
 * ========================================================================= */
void *CreateFileA(const char *lpFileName, uint32_t dwDesiredAccess, uint32_t dwShareMode, SECURITY_ATTRIBUTES *lpSecurityAttributes, uint32_t dwCreationDisposition, uint32_t dwFlagsAndAttributes, void *hTemplateFile);
void *CreateFileW(const uint16_t *lpFileName, uint32_t dwDesiredAccess, uint32_t dwShareMode, SECURITY_ATTRIBUTES *lpSecurityAttributes, uint32_t dwCreationDisposition, uint32_t dwFlagsAndAttributes, void *hTemplateFile);
void *CreateFile2(const uint16_t *lpFileName, uint32_t dwDesiredAccess, uint32_t dwShareMode, uint32_t dwCreationDisposition, void *pCreateExParams);
int ReadFile(void *hFile, void *lpBuffer, uint32_t nNumberOfBytesToRead, uint32_t *lpNumberOfBytesRead, OVERLAPPED *lpOverlapped);
int WriteFile(void *hFile, const void *lpBuffer, uint32_t nNumberOfBytesToWrite, uint32_t *lpNumberOfBytesWritten, OVERLAPPED *lpOverlapped);
int CloseHandle(void *hObject);
int FlushFileBuffers(void *hFile);
int DeleteFileA(const char *lpFileName);
int DeleteFileW(const uint16_t *lpFileName);
int CopyFileA(const char *lpExistingFileName, const char *lpNewFileName, int bFailIfExists);
int CopyFileW(const uint16_t *lpExistingFileName, const uint16_t *lpNewFileName, int bFailIfExists);
int MoveFileExA(const char *lpExistingFileName, const char *lpNewFileName, uint32_t dwFlags);
int MoveFileExW(const uint16_t *lpExistingFileName, const uint16_t *lpNewFileName, uint32_t dwFlags);
int CreateDirectoryA(const char *lpPathName, SECURITY_ATTRIBUTES *lpSecurityAttributes);
int CreateDirectoryW(const uint16_t *lpPathName, SECURITY_ATTRIBUTES *lpSecurityAttributes);
int RemoveDirectoryA(const char *lpPathName);
int RemoveDirectoryW(const uint16_t *lpPathName);
uint32_t GetFileAttributesA(const char *lpFileName);
uint32_t GetFileAttributesW(const uint16_t *lpFileName);
uint32_t GetFileSize(void *hFile, uint32_t *lpFileSizeHigh);
int GetFileSizeEx(void *hFile, LARGE_INTEGER *lpFileSize);
uint32_t SetFilePointer(void *hFile, int32_t lDistanceToMove, int32_t *lpDistanceToMoveHigh, uint32_t dwMoveMethod);
int SetFilePointerEx(void *hFile, int64_t liDistanceToMove, LARGE_INTEGER *lpNewFilePointer, uint32_t dwMoveMethod);
int LockFileEx(void *hFile, uint32_t dwFlags, uint32_t dwReserved, uint32_t nNumberOfBytesToLockLow, uint32_t nNumberOfBytesToLockHigh, OVERLAPPED *lpOverlapped);
int UnlockFileEx(void *hFile, uint32_t dwReserved, uint32_t nNumberOfBytesToUnlockLow, uint32_t nNumberOfBytesToUnlockHigh, OVERLAPPED *lpOverlapped);
void *FindFirstFileA(const char *lpFileName, WIN32_FIND_DATAA *lpFindFileData);
void *FindFirstFileW(const uint16_t *lpFileName, WIN32_FIND_DATAW *lpFindFileData);
int FindNextFileA(void *hFindFile, WIN32_FIND_DATAA *lpFindFileData);
int FindNextFileW(void *hFindFile, WIN32_FIND_DATAW *lpFindFileData);
int FindClose(void *hFindFile);
void *CreateFileMappingA(void *hFile, SECURITY_ATTRIBUTES *lpFileMappingAttributes, uint32_t flProtect, uint32_t dwMaximumSizeHigh, uint32_t dwMaximumSizeLow, const char *lpName);
void *CreateFileMappingW(void *hFile, SECURITY_ATTRIBUTES *lpFileMappingAttributes, uint32_t flProtect, uint32_t dwMaximumSizeHigh, uint32_t dwMaximumSizeLow, const uint16_t *lpName);
void *MapViewOfFile(void *hFileMappingObject, uint32_t dwDesiredAccess, uint32_t dwFileOffsetHigh, uint32_t dwFileOffsetLow, size_t dwNumberOfBytesToMap);
int UnmapViewOfFile(const void *lpBaseAddress);

void *VirtualAlloc(void *lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect);
void *VirtualAllocEx(void *hProcess, void *lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect);
int VirtualProtect(void *lpAddress, size_t dwSize, uint32_t flNewProtect, uint32_t *lpflOldProtect);
int VirtualProtectEx(void *hProcess, void *lpAddress, size_t dwSize, uint32_t flNewProtect, uint32_t *lpflOldProtect);
int VirtualFree(void *lpAddress, size_t dwSize, uint32_t dwFreeType);
int VirtualFreeEx(void *hProcess, void *lpAddress, size_t dwSize, uint32_t dwFreeType);
size_t VirtualQuery(const void *lpAddress, MEMORY_BASIC_INFORMATION *lpBuffer, size_t dwLength);
void *GetProcessHeap(void);
void *HeapCreate(uint32_t flOptions, size_t dwInitialSize, size_t dwMaximumSize);
int HeapDestroy(void *hHeap);
void *HeapAlloc(void *hHeap, uint32_t dwFlags, size_t dwBytes);
void *HeapReAlloc(void *hHeap, uint32_t dwFlags, void *lpMem, size_t dwBytes);
int HeapFree(void *hHeap, uint32_t dwFlags, void *lpMem);
void *LocalAlloc(uint32_t uFlags, size_t uBytes);
void *LocalFree(void *hMem);

void *LoadLibraryA(const char *lpLibFileName);
void *LoadLibraryW(const uint16_t *lpLibFileName);
void *LoadLibraryExA(const char *lpLibFileName, void *hFile, uint32_t dwFlags);
void *LoadLibraryExW(const uint16_t *lpLibFileName, void *hFile, uint32_t dwFlags);
int FreeLibrary(void *hLibModule);
void *GetProcAddress(void *hModule, const char *lpProcName);
void *GetModuleHandleA(const char *lpModuleName);
void *GetModuleHandleW(const uint16_t *lpModuleName);
uint32_t GetModuleFileNameA(void *hModule, char *lpFilename, uint32_t nSize);
uint32_t GetModuleFileNameW(void *hModule, uint16_t *lpFilename, uint32_t nSize);

int CreateProcessA(const char *lpApplicationName, char *lpCommandLine, SECURITY_ATTRIBUTES *lpProcessAttributes, SECURITY_ATTRIBUTES *lpThreadAttributes, int bInheritHandles, uint32_t dwCreationFlags, void *lpEnvironment, const char *lpCurrentDirectory, STARTUPINFOA *lpStartupInfo, PROCESS_INFORMATION *lpProcessInformation);
int CreateProcessW(const uint16_t *lpApplicationName, uint16_t *lpCommandLine, SECURITY_ATTRIBUTES *lpProcessAttributes, SECURITY_ATTRIBUTES *lpThreadAttributes, int bInheritHandles, uint32_t dwCreationFlags, void *lpEnvironment, const uint16_t *lpCurrentDirectory, STARTUPINFOW *lpStartupInfo, PROCESS_INFORMATION *lpProcessInformation);
void *OpenProcess(uint32_t dwDesiredAccess, int bInheritHandle, uint32_t dwProcessId);
int TerminateProcess(void *hProcess, uint32_t uExitCode);
int GetExitCodeProcess(void *hProcess, uint32_t *lpExitCode);
void *GetCurrentProcess(void);
uint32_t GetCurrentProcessId(void);
void *CreateThread(SECURITY_ATTRIBUTES *lpThreadAttributes, size_t dwStackSize, void *lpStartAddress, void *lpParameter, uint32_t dwCreationFlags, uint32_t *lpThreadId);
void *GetCurrentThread(void);
uint32_t GetCurrentThreadId(void);
void ExitProcess(uint32_t uExitCode);
void ExitThread(uint32_t dwExitCode);
uint32_t WaitForSingleObject(void *hHandle, uint32_t dwMilliseconds);
uint32_t WaitForMultipleObjects(uint32_t nCount, void *const *lpHandles, int bWaitAll, uint32_t dwMilliseconds);
void Sleep(uint32_t dwMilliseconds);
void *CreateEventA(SECURITY_ATTRIBUTES *lpEventAttributes, int bManualReset, int bInitialState, const char *lpName);
void *CreateEventW(SECURITY_ATTRIBUTES *lpEventAttributes, int bManualReset, int bInitialState, const uint16_t *lpName);
int SetEvent(void *hEvent);
int ResetEvent(void *hEvent);
void *CreateMutexA(SECURITY_ATTRIBUTES *lpMutexAttributes, int bInitialOwner, const char *lpName);
void *CreateMutexW(SECURITY_ATTRIBUTES *lpMutexAttributes, int bInitialOwner, const uint16_t *lpName);
int ReleaseMutex(void *hMutex);
void InitializeCriticalSection(CRITICAL_SECTION *lpCriticalSection);
int InitializeCriticalSectionAndSpinCount(CRITICAL_SECTION *lpCriticalSection, uint32_t dwSpinCount);
int InitializeCriticalSectionEx(CRITICAL_SECTION *lpCriticalSection, uint32_t dwSpinCount, uint32_t Flags);
void EnterCriticalSection(CRITICAL_SECTION *lpCriticalSection);
int TryEnterCriticalSection(CRITICAL_SECTION *lpCriticalSection);
void LeaveCriticalSection(CRITICAL_SECTION *lpCriticalSection);
void DeleteCriticalSection(CRITICAL_SECTION *lpCriticalSection);
void InitializeSRWLock(void *SRWLock);
void AcquireSRWLockExclusive(void *SRWLock);
void ReleaseSRWLockExclusive(void *SRWLock);
void AcquireSRWLockShared(void *SRWLock);
void ReleaseSRWLockShared(void *SRWLock);
void InitializeSListHead(void *ListHead);
void *InterlockedPushEntrySList(void *ListHead, void *ListEntry);
void *InterlockedPopEntrySList(void *ListHead);
uint32_t TlsAlloc(void);
void *TlsGetValue(uint32_t dwTlsIndex);
int TlsSetValue(uint32_t dwTlsIndex, void *lpTlsValue);
int TlsFree(uint32_t dwTlsIndex);
uint32_t FlsAlloc(void *lpCallback);
void *FlsGetValue(uint32_t dwFlsIndex);
int FlsSetValue(uint32_t dwFlsIndex, void *lpFlsData);
int FlsFree(uint32_t dwFlsIndex);
void GetSystemInfo(void *lpSystemInfo);
void GetNativeSystemInfo(void *lpSystemInfo);
int GetFileAttributesExA(const char *lpFileName, int fInfoLevelId, void *lpFileInformation);
int GetFileAttributesExW(const uint16_t *lpFileName, int fInfoLevelId, void *lpFileInformation);
void *CreateMutexExA(SECURITY_ATTRIBUTES *lpMutexAttributes, const char *lpName, uint32_t dwFlags, uint32_t dwDesiredAccess);
void *CreateMutexExW(SECURITY_ATTRIBUTES *lpMutexAttributes, const uint16_t *lpName, uint32_t dwFlags, uint32_t dwDesiredAccess);
uint32_t WaitForSingleObjectEx(void *hHandle, uint32_t dwMilliseconds, int bAlertable);
uint32_t SleepEx(uint32_t dwMilliseconds, int bAlertable);
int SwitchToThread(void);
void *EncodePointer(void *Ptr);
void *DecodePointer(void *Ptr);
int GetModuleHandleExA(uint32_t dwFlags, const char *lpModuleName, void **phModule);
int GetModuleHandleExW(uint32_t dwFlags, const uint16_t *lpModuleName, void **phModule);
uint32_t GetCurrentDirectoryA(uint32_t nBufferLength, char *lpBuffer);
uint32_t GetCurrentDirectoryW(uint32_t nBufferLength, uint16_t *lpBuffer);
int SetEndOfFile(void *hFile);
int AreFileApisANSI(void);
int SystemTimeToFileTime(const SYSTEMTIME *lpSystemTime, FILETIME *lpFileTime);
int LocalFileTimeToFileTime(const FILETIME *lpLocalFileTime, FILETIME *lpFileTime);
int GetFileInformationByHandle(void *hFile, void *lpFileInformation);
void *CreateFileMappingFromApp(void *hFile, SECURITY_ATTRIBUTES *SecurityAttributes, uint32_t PageProtection, uint64_t MaximumSize, const uint16_t *Name);
void *MapViewOfFileFromApp(void *hFileMappingObject, uint32_t DesiredAccess, uint64_t FileOffset, size_t NumberOfBytesToMap);
void RtlCaptureContext(void *ContextRecord);
void *RtlLookupFunctionEntry(uintptr_t ControlPc, uintptr_t *ImageBase, void *HistoryTable);
void *RtlVirtualUnwind(uint32_t HandlerType, uintptr_t ImageBase, uintptr_t ControlPc, void *FunctionEntry, void *ContextRecord, void **HandlerData, uintptr_t *EstablisherFrame, void *ContextPointers);
uint32_t UnhandledExceptionFilter(void *ExceptionInfo);
void *SetUnhandledExceptionFilter(void *lpTopLevelExceptionFilter);
int IsProcessorFeaturePresent(uint32_t ProcessorFeature);

uint32_t GetLastError(void);
void SetLastError(uint32_t dwErrCode);
uint32_t FormatMessageA(uint32_t dwFlags, const void *lpSource, uint32_t dwMessageId, uint32_t dwLanguageId, char *lpBuffer, uint32_t nSize, void *Arguments);
uint32_t FormatMessageW(uint32_t dwFlags, const void *lpSource, uint32_t dwMessageId, uint32_t dwLanguageId, uint16_t *lpBuffer, uint32_t nSize, void *Arguments);
int IsDebuggerPresent(void);
int CheckRemoteDebuggerPresent(void *hProcess, int *pbDebuggerPresent);
void OutputDebugStringA(const char *lpOutputString);
void OutputDebugStringW(const uint16_t *lpOutputString);
void GetSystemTime(SYSTEMTIME *lpSystemTime);
void GetSystemTimeAsFileTime(FILETIME *lpSystemTimeAsFileTime);
int QueryPerformanceCounter(LARGE_INTEGER *lpPerformanceCount);
int QueryPerformanceFrequency(LARGE_INTEGER *lpFrequency);
uint32_t GetTickCount(void);
uint64_t GetTickCount64(void);
uint32_t GetEnvironmentVariableA(const char *lpName, char *lpBuffer, uint32_t nSize);
uint32_t GetEnvironmentVariableW(const uint16_t *lpName, uint16_t *lpBuffer, uint32_t nSize);
int MultiByteToWideChar(uint32_t CodePage, uint32_t dwFlags, const char *lpMultiByteStr, int cbMultiByte, uint16_t *lpWideCharStr, int cchWideChar);
int WideCharToMultiByte(uint32_t CodePage, uint32_t dwFlags, const uint16_t *lpWideCharStr, int cchWideChar, char *lpMultiByteStr, int cbMultiByte, const char *lpDefaultChar, int *lpUsedDefaultChar);
uint32_t GetTempPathA(uint32_t nBufferLength, char *lpBuffer);
uint32_t GetTempPathW(uint32_t nBufferLength, uint16_t *lpBuffer);
uint32_t GetFullPathNameA(const char *lpFileName, uint32_t nBufferLength, char *lpBuffer, char **lpFilePart);
uint32_t GetFullPathNameW(const uint16_t *lpFileName, uint32_t nBufferLength, uint16_t *lpBuffer, uint16_t **lpFilePart);

/* Win32 Registry (Advapi32) & Crypto */
int32_t RegOpenKeyExA(void *hKey, const char *lpSubKey, uint32_t ulOptions, uint32_t samDesired, void **phkResult);
int32_t RegOpenKeyExW(void *hKey, const uint16_t *lpSubKey, uint32_t ulOptions, uint32_t samDesired, void **phkResult);
int32_t RegCreateKeyExA(void *hKey, const char *lpSubKey, uint32_t Reserved, char *lpClass, uint32_t dwOptions, uint32_t samDesired, SECURITY_ATTRIBUTES *lpSecurityAttributes, void **phkResult, uint32_t *lpdwDisposition);
int32_t RegCreateKeyExW(void *hKey, const uint16_t *lpSubKey, uint32_t Reserved, uint16_t *lpClass, uint32_t dwOptions, uint32_t samDesired, SECURITY_ATTRIBUTES *lpSecurityAttributes, void **phkResult, uint32_t *lpdwDisposition);
int32_t RegQueryValueExA(void *hKey, const char *lpValueName, uint32_t *lpReserved, uint32_t *lpType, uint8_t *lpData, uint32_t *lpcbData);
int32_t RegQueryValueExW(void *hKey, const uint16_t *lpValueName, uint32_t *lpReserved, uint32_t *lpType, uint8_t *lpData, uint32_t *lpcbData);
int32_t RegSetValueExA(void *hKey, const char *lpValueName, uint32_t Reserved, uint32_t dwType, const uint8_t *lpData, uint32_t cbData);
int32_t RegSetValueExW(void *hKey, const uint16_t *lpValueName, uint32_t Reserved, uint32_t dwType, const uint8_t *lpData, uint32_t cbData);
int32_t RegDeleteValueA(void *hKey, const char *lpValueName);
int32_t RegDeleteValueW(void *hKey, const uint16_t *lpValueName);
int32_t RegCloseKey(void *hKey);
int CryptAcquireContextA(void **phProv, const char *szContainer, const char *szProvider, uint32_t dwProvType, uint32_t dwFlags);
int CryptAcquireContextW(void **phProv, const uint16_t *szContainer, const uint16_t *szProvider, uint32_t dwProvType, uint32_t dwFlags);
int CryptGenRandom(uintptr_t hProv, uint32_t dwLen, uint8_t *pbBuffer);
int CryptReleaseContext(uintptr_t hProv, uint32_t dwFlags);
int32_t BCryptGenRandom(void *hAlgorithm, uint8_t *pbBuffer, uint32_t cbBuffer, uint32_t dwFlags);

/* Win32 UI (User32) */
int MessageBoxA(void *hWnd, const char *lpText, const char *lpCaption, uint32_t uType);
int MessageBoxW(void *hWnd, const uint16_t *lpText, const uint16_t *lpCaption, uint32_t uType);
void *GetForegroundWindow(void);
int GetWindowTextA(void *hWnd, char *lpString, int nMaxCount);
int GetWindowTextW(void *hWnd, uint16_t *lpString, int nMaxCount);
int16_t GetAsyncKeyState(int vKey);

/* Win32 Winsock2 & WinHTTP */
int WSAStartup(uint16_t wVersionRequested, WSADATA *lpWSAData);
int WSACleanup(void);
int WSAGetLastError(void);
int closesocket(uintptr_t s);
int ioctlsocket(uintptr_t s, int32_t cmd, uint32_t *argp);
void *WinHttpOpen(const uint16_t *pszAgentW, uint32_t dwAccessType, const uint16_t *pszProxyW, const uint16_t *pszProxyBypassW, uint32_t dwFlags);
void *WinHttpConnect(void *hSession, const uint16_t *pswzServerName, uint16_t nServerPort, uint32_t dwReserved);
void *WinHttpOpenRequest(void *hConnect, const uint16_t *pwszVerb, const uint16_t *pwszObjectName, const uint16_t *pwszVersion, const uint16_t *pwszReferrer, const uint16_t **ppwszAcceptTypes, uint32_t dwFlags);
int WinHttpSendRequest(void *hRequest, const uint16_t *lpszHeaders, uint32_t dwHeadersLength, void *lpOptional, uint32_t dwOptionalLength, uint32_t dwTotalLength, uintptr_t dwContext);
int WinHttpReceiveResponse(void *hRequest, void *lpReserved);
int WinHttpReadData(void *hRequest, void *lpBuffer, uint32_t dwNumberOfBytesToRead, uint32_t *lpdwNumberOfBytesRead);
int WinHttpCloseHandle(void *hInternet);

/* Win32 Native API (ntdll) */
int32_t NtAllocateVirtualMemory(void *ProcessHandle, void **BaseAddress, uintptr_t ZeroBits, size_t *RegionSize, uint32_t AllocationType, uint32_t Protect);
int32_t NtProtectVirtualMemory(void *ProcessHandle, void **BaseAddress, size_t *RegionSize, uint32_t NewProtect, uint32_t *OldProtect);
int32_t NtFreeVirtualMemory(void *ProcessHandle, void **BaseAddress, size_t *RegionSize, uint32_t FreeType);
int32_t NtQueryInformationProcess(void *ProcessHandle, uint32_t ProcessInformationClass, void *ProcessInformation, uint32_t ProcessInformationLength, uint32_t *ReturnLength);
int32_t NtClose(void *Handle);
void RtlInitUnicodeString(UNICODE_STRING *DestinationString, const uint16_t *SourceString);

/* =========================================================================
 * WASI Preview1 Syscalls
 * ========================================================================= */
int fd_write(int fd, const void *iovs, int iovs_len, int *nwritten);
int fd_read(int fd, void *iovs, int iovs_len, int *nread);
int fd_close(int fd);
int fd_seek(int fd, long offset, int whence, long *newoffset);
int fd_fdstat_get(int fd, void *stat);
int fd_prestat_get(int fd, void *prestat);
int fd_prestat_dir_name(int fd, char *path, int path_len);
int args_sizes_get(int *argc, int *argv_buf_size);
int args_get(char **argv, char *argv_buf);
int environ_sizes_get(int *environc, int *environ_buf_size);
int environ_get(char **environ, char *environ_buf);
int clock_time_get(int id, long precision, long *time);
int random_get(void *buf, int buf_len);
void proc_exit(int code);
int path_open(int dirfd, int dirflags, const char *path, int path_len, int oflags, long fs_rights_base, long fs_rights_inheriting, int fdflags, int *opened_fd);

/* =========================================================================
 * C++ Itanium ABI & GNU Runtime Helpers
 * ========================================================================= */
void _ZdlPv(void *ptr);
void _ZdlPvm(void *ptr, size_t size);
void _ZdaPv(void *ptr);
void _ZdaPvm(void *ptr, size_t size);
void error(int status, int errnum, const char *format, ...);
"#;

static BUILTIN_LIB: OnceLock<TypeLibrary> = OnceLock::new();

pub(crate) fn builtin_lib() -> &'static TypeLibrary {
    BUILTIN_LIB.get_or_init(build_stdlib_lib)
}

pub(crate) fn builtin_map() -> &'static BTreeMap<String, FunctionSignature> {
    &builtin_lib().functions
}

/// Return a fresh map of built-in standard C, POSIX, Apple, Win32, and Rust prototypes.
pub fn builtin_stdlib_prototypes() -> BTreeMap<String, FunctionSignature> {
    builtin_lib().functions.clone()
}

/// Return a fresh map of built-in core POSIX, Darwin, and Win32 struct definitions.
pub fn builtin_stdlib_types() -> BTreeMap<String, TypeKind> {
    builtin_lib().definitions.clone()
}

/// Normalize symbol decoration (`KERNEL32.dll!CreateFileA`, `_foo@28`, `__imp_foo`, `foo@plt.sec`, `foo$stub`, `foo$INODE64`, `memcpy@@GLIBC_2.14`) to canonical name.
pub fn normalize_symbol_name(name: &str) -> &str {
    let mut s = name.trim();
    if let Some((_, sym)) = s.rsplit_once('!') {
        s = sym;
    }
    s = s
        .strip_suffix("@plt.sec")
        .or_else(|| s.strip_suffix("@plt"))
        .or_else(|| s.strip_suffix("$stub"))
        .or_else(|| s.strip_suffix("$INODE64"))
        .unwrap_or(s);
    if let Some((base, _ver)) = s.split_once("@@") {
        s = base;
    } else if let Some((base, suffix)) = s.rsplit_once('@')
        && !base.is_empty()
        && !suffix.is_empty()
        && (suffix.bytes().all(|b| b.is_ascii_digit()) || suffix.starts_with("GLIBC_"))
    {
        s = base;
    }
    s = s
        .strip_prefix("wasi_snapshot_preview1.")
        .or_else(|| s.strip_prefix("wasi_unstable."))
        .or_else(|| s.strip_prefix("env."))
        .or_else(|| s.strip_prefix("__imp__"))
        .or_else(|| s.strip_prefix("__imp_"))
        .or_else(|| s.strip_prefix("_imp__"))
        .or_else(|| s.strip_prefix("imp_"))
        .unwrap_or(s);
    if !s.starts_with("__") && !s.starts_with("_Z") {
        s = s.strip_prefix('_').unwrap_or(s);
    }
    s
}

fn build_stdlib_lib() -> TypeLibrary {
    let mut lib = match parse_c_declarations(STDLIB_DECLS) {
        Ok(lib) => lib,
        Err(err) => panic!("built-in stdlib declarations must parse cleanly: {err}"),
    };

    // Rust runtime entry shim (uses `::` path not accepted as C identifier)
    let void_ptr = TypeKind::Pointer(Box::new(TypeKind::Void));
    let char_ptr_ptr = TypeKind::Pointer(Box::new(TypeKind::Pointer(Box::new(TypeKind::Int {
        bits: 8,
        signed: true,
    }))));
    let isize_t = TypeKind::Int {
        bits: 64,
        signed: true,
    };
    let u8_t = TypeKind::Int {
        bits: 8,
        signed: false,
    };
    lib.functions.insert(
        "std::rt::lang_start_internal".into(),
        FunctionSignature {
            convention: CallingConvention::Unknown,
            return_type: Box::new(isize_t.clone()),
            params: vec![
                ("main".into(), void_ptr.clone()),
                ("vtable".into(), void_ptr),
                ("argc".into(), isize_t),
                ("argv".into(), char_ptr_ptr),
                ("sigpipe".into(), u8_t),
            ],
            variadic: false,
            noreturn: false,
            format_arg_index: None,
        },
    );

    // Populate canonical noreturn and printf/scanf format-string argument metadata.
    const NORETURN_FNS: &[&str] = &[
        "abort",
        "exit",
        "_exit",
        "_Exit",
        "quick_exit",
        "thrd_exit",
        "longjmp",
        "_longjmp",
        "siglongjmp",
        "__stack_chk_fail",
        "__stack_chk_fail_local",
        "__chk_fail",
        "__assert_fail",
        "__assert_rtn",
        "err",
        "errx",
        "verr",
        "verrx",
        "ExitProcess",
        "FatalExit",
        "RaiseException",
        "_CxxThrowException",
        "_invalid_parameter_noinfo_noreturn",
        "k_panic",
        "abort_with_reason",
    ];
    for &name in NORETURN_FNS {
        if let Some(sig) = lib.functions.get_mut(name) {
            sig.noreturn = true;
        }
    }
    const FORMAT_ARG_FNS: &[(&str, u8)] = &[
        ("printf", 0),
        ("vprintf", 0),
        ("wprintf", 0),
        ("vwprintf", 0),
        ("fprintf", 1),
        ("vfprintf", 1),
        ("dprintf", 1),
        ("vdprintf", 1),
        ("sprintf", 1),
        ("vsprintf", 1),
        ("snprintf", 2),
        ("vsnprintf", 2),
        ("_snprintf", 2),
        ("_snwprintf", 2),
        ("swprintf", 2),
        ("asprintf", 1),
        ("vasprintf", 1),
        ("scanf", 0),
        ("vscanf", 0),
        ("fscanf", 1),
        ("vfscanf", 1),
        ("sscanf", 1),
        ("vsscanf", 1),
        ("syslog", 1),
        ("vsyslog", 1),
        ("err", 1),
        ("errx", 1),
        ("verr", 1),
        ("verrx", 1),
        ("warn", 0),
        ("warnx", 0),
        ("vwarn", 0),
        ("vwarnx", 0),
        ("BIO_printf", 1),
        ("BIO_vprintf", 1),
        ("BIO_snprintf", 2),
        ("BIO_vsnprintf", 2),
        ("wsprintfA", 1),
        ("wsprintfW", 1),
        ("printk", 0),
        ("esp_log_write", 2),
        ("slog2f", 3),
        ("__printf_chk", 1),
        ("__fprintf_chk", 2),
        ("__sprintf_chk", 3),
        ("__snprintf_chk", 4),
    ];
    for &(name, idx) in FORMAT_ARG_FNS {
        if let Some(sig) = lib.functions.get_mut(name) {
            sig.format_arg_index = Some(idx);
        }
    }

    lib
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compute_layout;

    #[test]
    fn built_in_stdlib_prototypes_resolve_common_and_decorated_symbols() {
        let builtins = builtin_stdlib_prototypes();
        assert!(builtins.len() >= 300, "count={}", builtins.len());
        assert_eq!(builtins["isatty"].params.len(), 1);
        assert_eq!(builtins["getopt_long"].params.len(), 5);
        assert_eq!(builtins["std::rt::lang_start_internal"].params.len(), 5);

        let empty = TypeLibrary::default();
        assert!(empty.get_function("_isatty").is_none());
        let sig = empty.get_function_with_builtins("_isatty").unwrap();
        assert_eq!(sig.params.len(), 1);
        let sig_plt = empty.get_function_with_builtins("getenv@plt").unwrap();
        assert_eq!(sig_plt.params.len(), 1);
        let sig_imp = empty
            .get_function_with_builtins("__imp_CreateFileA")
            .unwrap();
        assert_eq!(sig_imp.params.len(), 7);
        let sig_dll = empty
            .get_function_with_builtins("KERNEL32.dll!CreateFileW")
            .unwrap();
        assert_eq!(sig_dll.params.len(), 7);
        let sig_reg = empty
            .get_function_with_builtins("ADVAPI32.dll!RegOpenKeyExW")
            .unwrap();
        assert_eq!(sig_reg.params.len(), 5);
        let sig_stdcall = empty.get_function_with_builtins("_CreateFileA@28").unwrap();
        assert_eq!(sig_stdcall.params.len(), 7);
        let sig_ver = empty
            .get_function_with_builtins("memcpy@@GLIBC_2.14")
            .unwrap();
        assert_eq!(sig_ver.params.len(), 3);
        let sig_chk = empty.get_function_with_builtins("__printf_chk").unwrap();
        assert!(sig_chk.variadic);

        let full = TypeLibrary::with_builtins();
        assert!(compute_layout(full.get("OVERLAPPED").unwrap(), &full, 8).is_ok());
        assert!(compute_layout(full.get("SECURITY_ATTRIBUTES").unwrap(), &full, 8).is_ok());
        assert!(compute_layout(full.get("sockaddr").unwrap(), &full, 8).is_ok());
        assert!(compute_layout(full.get("stat").unwrap(), &full, 8).is_ok());

        assert_eq!(normalize_symbol_name("_ZdlPv"), "_ZdlPv");
        for sym in ["_ZdlPv", "_ZdlPvm", "_ZdaPv", "_ZdaPvm", "error"] {
            let sig = empty.get_function_with_builtins(sym).unwrap();
            assert_eq!(*sig.return_type, TypeKind::Void, "expected void for {sym}");
        }
        for sym in [
            "__explicit_bzero_chk",
            "__fread_chk",
            "__read_chk",
            "__strcat_chk",
            "__asprintf_chk",
            "__mempcpy_chk",
            "__poll_chk",
            "getpwnam",
            "getpwuid",
        ] {
            assert!(
                empty.get_function_with_builtins(sym).is_some(),
                "expected builtin prototype for {sym}"
            );
        }
        let ebzero = empty
            .get_function_with_builtins("__explicit_bzero_chk")
            .unwrap();
        assert_eq!(ebzero.params.len(), 3);
        assert_eq!(*ebzero.return_type, TypeKind::Void);

        let gtc = empty.get_function_with_builtins("GetTickCount").unwrap();
        assert!(gtc.params.is_empty());
        assert_eq!(
            *gtc.return_type,
            TypeKind::Int {
                bits: 32,
                signed: false
            }
        );

        let dcast = empty
            .get_function_with_builtins("__dynamic_cast")
            .expect("__dynamic_cast builtin prototype");
        assert_eq!(dcast.params.len(), 4);
        assert!(matches!(*dcast.return_type, TypeKind::Pointer(_)));
        for sym in [
            "__cxa_guard_acquire",
            "__cxa_guard_release",
            "__cxa_guard_abort",
            "__cxa_bad_cast",
            "__cxa_bad_typeid",
        ] {
            assert!(
                empty.get_function_with_builtins(sym).is_some(),
                "expected builtin prototype for {sym}"
            );
        }
    }
}
