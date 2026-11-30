//! Built-in standard C, POSIX, Apple, Win32, and Rust runtime prototypes.

use crate::{CallingConvention, FunctionSignature, TypeKind, parser::parse_c_declarations};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const STDLIB_DECLS: &str = r#"
/* C / POSIX I/O, locale, string, process, memory */
char *setlocale(int category, const char *locale);
int compat_mode(const char *function, const char *mode);
int isatty(int fd);
char *getenv(const char *name);
int setenv(const char *name, const char *value, int overwrite);
int unsetenv(const char *name);
int ioctl(int fd, unsigned long request, ...);
long long strtonum(const char *numstr, long long minval, long long maxval, const char **errstrp);
int getopt(int argc, char **argv, const char *optstring);
int getopt_long(int argc, char **argv, const char *optstring, const void *longopts, int *longindex);
int getopt_long_only(int argc, char **argv, const char *optstring, const void *longopts, int *longindex);

int printf(const char *format, ...);
int fprintf(void *stream, const char *format, ...);
int dprintf(int fd, const char *format, ...);
int sprintf(char *str, const char *format, ...);
int snprintf(char *str, size_t size, const char *format, ...);
int __printf_chk(int flag, const char *format, ...);
int __fprintf_chk(void *stream, int flag, const char *format, ...);
int __sprintf_chk(char *str, int flag, size_t strlen, const char *format, ...);
int __snprintf_chk(char *str, size_t maxlen, int flag, size_t strlen, const char *format, ...);
int vprintf(const char *format, void *ap);
int vfprintf(void *stream, const char *format, void *ap);
int vsnprintf(char *str, size_t size, const char *format, void *ap);
int puts(const char *s);
int fputs(const char *s, void *stream);
int putchar(int c);
int fputc(int c, void *stream);
int fflush(void *stream);

void *malloc(size_t size);
void *calloc(size_t nmemb, size_t size);
void *realloc(void *ptr, size_t size);
void free(void *ptr);
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *b, int c, size_t len);
void bzero(void *s, size_t n);
void __bzero(void *s, size_t n);
void *__memcpy_chk(void *dst, const void *src, size_t n, size_t dstlen);
void *__memmove_chk(void *dst, const void *src, size_t n, size_t dstlen);
void *__memset_chk(void *dst, int c, size_t len, size_t dstlen);
int memcmp(const void *s1, const void *s2, size_t n);
void *memchr(const void *s, int c, size_t n);
void *__cxa_begin_catch(void *exception_object);
void __cxa_end_catch(void);

size_t strlen(const char *s);
size_t strnlen(const char *s, size_t maxlen);
int strcmp(const char *s1, const char *s2);
int strncmp(const char *s1, const char *s2, size_t n);
int strcasecmp(const char *s1, const char *s2);
int strncasecmp(const char *s1, const char *s2, size_t n);
int strcoll(const char *s1, const char *s2);
char *strcpy(char *dst, const char *src);
char *strncpy(char *dst, const char *src, size_t len);
size_t strlcpy(char *dst, const char *src, size_t dstsize);
size_t strlcat(char *dst, const char *src, size_t dstsize);
char *__strcpy_chk(char *dst, const char *src, size_t dstlen);
char *__strncpy_chk(char *dst, const char *src, size_t len, size_t dstlen);
size_t __strlcpy_chk(char *dst, const char *src, size_t dstsize, size_t dstlen);
size_t __strlcat_chk(char *dst, const char *src, size_t dstsize, size_t dstlen);
char *strcat(char *s, const char *append);
char *strchr(const char *s, int c);
char *strrchr(const char *s, int c);
char *strstr(const char *haystack, const char *needle);
char *strdup(const char *s1);
char *strndup(const char *s1, size_t n);
char *strerror(int errnum);

int atoi(const char *str);
long atol(const char *str);
long strtol(const char *nptr, char **endptr, int base);
unsigned long strtoul(const char *nptr, char **endptr, int base);
long long strtoll(const char *nptr, char **endptr, int base);
unsigned long long strtoull(const char *nptr, char **endptr, int base);

int open(const char *path, int oflag, ...);
int close(int fd);
ssize_t read(int fd, void *buf, size_t nbyte);
ssize_t write(int fd, const void *buf, size_t nbyte);
long lseek(int fd, long offset, int whence);
int stat(const char *path, void *buf);
int lstat(const char *path, void *buf);
int fstat(int fd, void *buf);
void *mmap(void *addr, size_t len, int prot, int flags, int fd, long offset);
int munmap(void *addr, size_t len);
int mprotect(void *addr, size_t len, int prot);

void exit(int status);
void _exit(int status);
void abort(void);
void err(int eval, const char *fmt, ...);
void errx(int eval, const char *fmt, ...);
void errc(int eval, int code, const char *fmt, ...);
void warn(const char *fmt, ...);
void warnx(const char *fmt, ...);
void warnc(int code, const char *fmt, ...);

void *fopen(const char *path, const char *mode);
int fclose(void *stream);
size_t fread(void *ptr, size_t size, size_t nmemb, void *stream);
size_t fwrite(const void *ptr, size_t size, size_t nmemb, void *stream);
char *fgets(char *str, int size, void *stream);
int fseek(void *stream, long offset, int whence);
long ftell(void *stream);

void *signal(int sig, void *func);
int sigaction(int sig, const void *act, void *oact);
int pthread_create(void *thread, const void *attr, void *start_routine, void *arg);
int pthread_join(void *thread, void **value_ptr);
void *dlopen(const char *path, int mode);
void *dlsym(void *handle, const char *symbol);
void qsort(void *base, size_t nel, size_t width, void *compar);
void *bsearch(const void *key, const void *base, size_t nel, size_t width, void *compar);

int socket(int domain, int type, int protocol);
int connect(int sockfd, const void *addr, unsigned int addrlen);
int bind(int sockfd, const void *addr, unsigned int addrlen);
int listen(int sockfd, int backlog);
int accept(int sockfd, void *addr, unsigned int *addrlen);
ssize_t send(int sockfd, const void *buf, size_t len, int flags);
ssize_t recv(int sockfd, void *buf, size_t len, int flags);

uint32_t arc4random(void);
uint32_t arc4random_uniform(uint32_t upper_bound);
void *objc_msgSend(void *self_obj, void *op, ...);
void *objc_retain(void *obj);
void objc_release(void *obj);
void __stack_chk_fail(void);

/* Win32 core APIs */
void *CreateFileA(const char *lpFileName, uint32_t dwDesiredAccess, uint32_t dwShareMode, void *lpSecurityAttributes, uint32_t dwCreationDisposition, uint32_t dwFlagsAndAttributes, void *hTemplateFile);
void *CreateFileW(const uint16_t *lpFileName, uint32_t dwDesiredAccess, uint32_t dwShareMode, void *lpSecurityAttributes, uint32_t dwCreationDisposition, uint32_t dwFlagsAndAttributes, void *hTemplateFile);
int ReadFile(void *hFile, void *lpBuffer, uint32_t nNumberOfBytesToRead, uint32_t *lpNumberOfBytesRead, void *lpOverlapped);
int WriteFile(void *hFile, const void *lpBuffer, uint32_t nNumberOfBytesToWrite, uint32_t *lpNumberOfBytesWritten, void *lpOverlapped);
int CloseHandle(void *hObject);
void *VirtualAlloc(void *lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect);
int VirtualProtect(void *lpAddress, size_t dwSize, uint32_t flNewProtect, uint32_t *lpflOldProtect);
int VirtualFree(void *lpAddress, size_t dwSize, uint32_t dwFreeType);
void *LoadLibraryA(const char *lpLibFileName);
void *LoadLibraryW(const uint16_t *lpLibFileName);
void *GetProcAddress(void *hModule, const char *lpProcName);
void *GetModuleHandleA(const char *lpModuleName);
void *GetModuleHandleW(const uint16_t *lpModuleName);
void ExitProcess(uint32_t uExitCode);
int MessageBoxA(void *hWnd, const char *lpText, const char *lpCaption, uint32_t uType);
int MessageBoxW(void *hWnd, const uint16_t *lpText, const uint16_t *lpCaption, uint32_t uType);
uint32_t GetLastError(void);
void *HeapAlloc(void *hHeap, uint32_t dwFlags, size_t dwBytes);
int HeapFree(void *hHeap, uint32_t dwFlags, void *lpMem);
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
"#;

static BUILTIN_MAP: OnceLock<BTreeMap<String, FunctionSignature>> = OnceLock::new();

pub(crate) fn builtin_map() -> &'static BTreeMap<String, FunctionSignature> {
    BUILTIN_MAP.get_or_init(build_stdlib_map)
}

/// Return a fresh map of built-in standard C, POSIX, Apple, Win32, and Rust prototypes.
pub fn builtin_stdlib_prototypes() -> BTreeMap<String, FunctionSignature> {
    builtin_map().clone()
}

/// Normalize symbol decoration (`_foo`, `__imp_foo`, `foo@plt`, `foo$stub`, `foo$INODE64`) to canonical name.
pub fn normalize_symbol_name(name: &str) -> &str {
    let s = name.trim();
    let s = s
        .strip_suffix("@plt")
        .or_else(|| s.strip_suffix("$stub"))
        .or_else(|| s.strip_suffix("$INODE64"))
        .unwrap_or(s);
    let s = s
        .strip_prefix("wasi_snapshot_preview1.")
        .or_else(|| s.strip_prefix("wasi_unstable."))
        .or_else(|| s.strip_prefix("env."))
        .or_else(|| s.strip_prefix("__imp_"))
        .or_else(|| s.strip_prefix("imp_"))
        .unwrap_or(s);
    s.strip_prefix('_').unwrap_or(s)
}

fn build_stdlib_map() -> BTreeMap<String, FunctionSignature> {
    let mut map = match parse_c_declarations(STDLIB_DECLS) {
        Ok(lib) => lib.functions,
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
    map.insert(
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
        },
    );

    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TypeLibrary;

    #[test]
    fn built_in_stdlib_prototypes_resolve_common_and_decorated_symbols() {
        let builtins = builtin_stdlib_prototypes();
        assert!(builtins.len() >= 65, "count={}", builtins.len());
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
    }
}
