/*
 * Driver Signature Tool for Windows
 * Lists digital signatures in a PE (driver/executable) and removes one selected signature.
 *
 * Build: Open driver_sig_tool.vcxproj or driver-sig-tool.sln in Visual Studio.
 *
 * Requires elevation to modify signed system files.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ImageHlp for certificate enumeration */
#include <imagehlp.h>
#include <wincrypt.h>

#pragma comment(lib, "imagehlp.lib")
#pragma comment(lib, "crypt32.lib")

/* OID for nested signatures (szOID_NESTED_SIGNATURE) */
#define szOID_NESTED_SIGNATURE "1.3.6.1.4.1.311.2.4.1"

/* Certificate type names for display */
#define CERT_TYPE_X509                0x0001
#define CERT_TYPE_PKCS_SIGNED_DATA    0x0002
#define CERT_TYPE_RESERVED_1          0x0003
#define CERT_TYPE_TS_STACK_SIGNED     0x0004

static const char* cert_type_name(WORD type)
{
    switch (type) {
        case CERT_TYPE_X509:                return "X.509";
        case CERT_TYPE_PKCS_SIGNED_DATA:    return "PKCS#7 Signed Data (Authenticode)";
        case CERT_TYPE_RESERVED_1:          return "Reserved";
        case CERT_TYPE_TS_STACK_SIGNED:     return "Terminal Server Stack Signed";
        default:                            return "Unknown";
    }
}

/* Structure to hold signature info for enumeration */
typedef struct _SIG_INFO {
    DWORD win_cert_index;       /* Index in PE certificate table (0-based) */
    DWORD nesting_level;        /* 0 = top-level, 1+ = nested */
    DWORD size;                 /* Size of the signature data */
    WORD  cert_type;            /* Certificate type */
    BYTE* pkcs7_data;           /* PKCS#7 blob (for nested sigs, this is the nested blob) */
    DWORD pkcs7_size;
} SIG_INFO;

/* Forward declaration */
static int enumerate_nested_signatures(BYTE* pkcs7_data, DWORD pkcs7_size,
                                       DWORD win_cert_index, DWORD nesting_level,
                                       SIG_INFO** sigs, DWORD* sig_count, DWORD* sig_capacity);

/* Add a signature to the array */
static int add_sig_info(SIG_INFO** sigs, DWORD* count, DWORD* capacity,
                        DWORD win_cert_idx, DWORD nesting, DWORD size, WORD type,
                        BYTE* pkcs7, DWORD pkcs7_sz)
{
    if (*count >= *capacity) {
        DWORD new_cap = (*capacity == 0) ? 16 : (*capacity * 2);
        SIG_INFO* new_arr = (SIG_INFO*)realloc(*sigs, new_cap * sizeof(SIG_INFO));
        if (!new_arr) return -1;
        *sigs = new_arr;
        *capacity = new_cap;
    }
    SIG_INFO* s = &(*sigs)[*count];
    s->win_cert_index = win_cert_idx;
    s->nesting_level = nesting;
    s->size = size;
    s->cert_type = type;
    s->pkcs7_data = pkcs7;
    s->pkcs7_size = pkcs7_sz;
    (*count)++;
    return 0;
}

/* Parse PKCS#7 and extract nested signatures */
static int enumerate_nested_signatures(BYTE* pkcs7_data, DWORD pkcs7_size,
                                       DWORD win_cert_index, DWORD nesting_level,
                                       SIG_INFO** sigs, DWORD* sig_count, DWORD* sig_capacity)
{
    HCRYPTMSG hMsg = NULL;
    DWORD signer_count = 0, signer_count_size = sizeof(signer_count);
    DWORD i;

    hMsg = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                0, 0, 0, NULL, NULL);
    if (!hMsg) return -1;

    if (!CryptMsgUpdate(hMsg, pkcs7_data, pkcs7_size, TRUE)) {
        CryptMsgClose(hMsg);
        return -1;
    }

    if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_COUNT_PARAM, 0, &signer_count, &signer_count_size)) {
        CryptMsgClose(hMsg);
        return -1;
    }

    for (i = 0; i < signer_count; i++) {
        DWORD unauth_attr_size = 0;
        BYTE* unauth_attr_data = NULL;
        DWORD j;
        PCRYPT_ATTRIBUTES attrs;

        if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_UNAUTH_ATTR_PARAM, i, NULL, &unauth_attr_size)) {
            continue;
        }
        unauth_attr_data = (BYTE*)malloc(unauth_attr_size);
        if (!unauth_attr_data) continue;

        if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_UNAUTH_ATTR_PARAM, i, unauth_attr_data, &unauth_attr_size)) {
            free(unauth_attr_data);
            continue;
        }

        attrs = (PCRYPT_ATTRIBUTES)unauth_attr_data;
        for (j = 0; j < attrs->cAttr; j++) {
            if (strcmp(attrs->rgAttr[j].pszObjId, szOID_NESTED_SIGNATURE) == 0) {
                DWORD k;
                for (k = 0; k < attrs->rgAttr[j].cValue; k++) {
                    BYTE* nested_data = attrs->rgAttr[j].rgValue[k].pbData;
                    DWORD nested_size = attrs->rgAttr[j].rgValue[k].cbData;

                    add_sig_info(sigs, sig_count, sig_capacity,
                                 win_cert_index, nesting_level + 1, nested_size,
                                 CERT_TYPE_PKCS_SIGNED_DATA, nested_data, nested_size);

                    enumerate_nested_signatures(nested_data, nested_size,
                                                win_cert_index, nesting_level + 1,
                                                sigs, sig_count, sig_capacity);
                }
            }
        }
        free(unauth_attr_data);
    }

    CryptMsgClose(hMsg);
    return 0;
}

/* List all certificates in the PE file using ImageHlp, including nested signatures */
static int list_signatures(const char* path)
{
    HANDLE hFile;
    DWORD cert_count = 0;
    DWORD* indices = NULL;
    DWORD i;
    SIG_INFO* all_sigs = NULL;
    DWORD all_sig_count = 0, all_sig_capacity = 0;

    hFile = CreateFileA(path,
                        GENERIC_READ,
                        FILE_SHARE_READ,
                        NULL,
                        OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL,
                        NULL);

    if (hFile == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "Error: Cannot open file '%s' (error %lu)\n", path, GetLastError());
        return -1;
    }

    /* Get count of all certificate types (may need two calls: count then indices) */
    if (!ImageEnumerateCertificates(hFile, CERT_SECTION_TYPE_ANY, &cert_count, NULL, 0)) {
        DWORD err = GetLastError();
        if (cert_count == 0) {
            printf("No digital signatures found in '%s'.\n", path);
            CloseHandle(hFile);
            return 0;
        }
        if (err != ERROR_INSUFFICIENT_BUFFER) {
            fprintf(stderr, "Error: ImageEnumerateCertificates failed (error %lu)\n", err);
            CloseHandle(hFile);
            return -1;
        }
    }

    if (cert_count == 0) {
        printf("No digital signatures found in '%s'.\n", path);
        CloseHandle(hFile);
        return 0;
    }

    indices = (DWORD*)malloc(cert_count * sizeof(DWORD));
    if (!indices) {
        fprintf(stderr, "Error: Out of memory\n");
        CloseHandle(hFile);
        return -1;
    }

    if (!ImageEnumerateCertificates(hFile, CERT_SECTION_TYPE_ANY, &cert_count, indices, cert_count)) {
        fprintf(stderr, "Error: ImageEnumerateCertificates (indices) failed (error %lu)\n", GetLastError());
        free(indices);
        CloseHandle(hFile);
        return -1;
    }

    /* First pass: collect all signatures including nested ones */
    for (i = 0; i < cert_count; i++) {
        WIN_CERTIFICATE* cert = NULL;
        DWORD len = 0;

        ImageGetCertificateData(hFile, indices[i], NULL, &len);
        if (len == 0)
            continue;

        cert = (WIN_CERTIFICATE*)malloc(len);
        if (!cert)
            continue;

        cert->dwLength = len;
        if (!ImageGetCertificateData(hFile, indices[i], cert, &len)) {
            free(cert);
            continue;
        }

        /* Add the top-level certificate */
        add_sig_info(&all_sigs, &all_sig_count, &all_sig_capacity,
                     i, 0, cert->dwLength, cert->wCertificateType,
                     cert->bCertificate, cert->dwLength - offsetof(WIN_CERTIFICATE, bCertificate));

        /* If it's PKCS#7, look for nested signatures */
        if (cert->wCertificateType == CERT_TYPE_PKCS_SIGNED_DATA) {
            BYTE* pkcs7_data = cert->bCertificate;
            DWORD pkcs7_size = cert->dwLength - offsetof(WIN_CERTIFICATE, bCertificate);
            enumerate_nested_signatures(pkcs7_data, pkcs7_size, i, 0,
                                        &all_sigs, &all_sig_count, &all_sig_capacity);
        }

        free(cert);
    }

    printf("Digital signatures in '%s':\n\n", path);
    printf("  #  Type                                Size (bytes)  Removable\n");
    printf(" ---  ----------------------------------  ------------  ---------\n");

    {
        DWORD removable_count = 0;
        for (i = 0; i < all_sig_count; i++) {
            SIG_INFO* s = &all_sigs[i];
            char type_buf[64];
            const char* removable;

            if (s->nesting_level == 0) {
                snprintf(type_buf, sizeof(type_buf), "%s", cert_type_name(s->cert_type));
                removable = "Yes";
                removable_count++;
            } else {
                snprintf(type_buf, sizeof(type_buf), "  (nested) %s", cert_type_name(s->cert_type));
                removable = "No";
            }

            printf("  %2u  %-34s  %10u  %s\n",
                   (unsigned)i + 1,
                   type_buf,
                   (unsigned)s->size,
                   removable);
        }

        printf("\nTotal: %lu signature(s), %lu removable.\n", all_sig_count, removable_count);
        if (removable_count > 0) {
            printf("Use option -r <index> to remove a top-level signature (1-based index).\n");
            printf("Note: Nested signatures are embedded in PKCS#7 and cannot be removed individually.\n");
        }
    }

    if (all_sigs) free(all_sigs);
    free(indices);
    CloseHandle(hFile);
    return (int)all_sig_count;
}

/*
 * PE certificate table: DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].
 * VirtualAddress is a FILE OFFSET (not RVA). Size is total size of cert table.
 * Table is a concatenation of WIN_CERTIFICATE entries (each aligned to 8 bytes in practice).
 */
#define IMAGE_DIRECTORY_ENTRY_SECURITY  4

static int remove_signature_by_index(const char* path, DWORD one_based_index)
{
    HANDLE hFile;
    IMAGE_DOS_HEADER dos;
    DWORD cert_file_offset, cert_table_size;
    DWORD optional_header_size;
    DWORD cert_size_offset; /* file offset of DataDirectory[4].Size */
    BYTE* opt_header = NULL;
    BYTE* cert_buf = NULL;
    BYTE* new_buf = NULL;
    DWORD new_size = 0;
    DWORD off = 0;
    DWORD cert_index = 0;
    DWORD remove_len = 0;
    LARGE_INTEGER file_pos;
    IMAGE_DATA_DIRECTORY* sec_dir;
    int result = -1;

    if (one_based_index == 0) {
        fprintf(stderr, "Error: Certificate index must be >= 1.\n");
        return -1;
    }

    hFile = CreateFileA(path,
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        NULL,
                        OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL,
                        NULL);

    if (hFile == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "Error: Cannot open file for read/write (error %lu). Try running as Administrator.\n", GetLastError());
        return -1;
    }

    if (!ReadFile(hFile, &dos, sizeof(dos), NULL, NULL) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        fprintf(stderr, "Error: Not a valid PE file (DOS header).\n");
        goto done;
    }

    file_pos.QuadPart = dos.e_lfanew + 4;
    if (SetFilePointer(hFile, file_pos.LowPart, &file_pos.HighPart, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
        fprintf(stderr, "Error: Invalid PE (seek NT headers).\n");
        goto done;
    }

    /* Read file header to get SizeOfOptionalHeader */
    {
        IMAGE_FILE_HEADER fh;
        if (!ReadFile(hFile, &fh, sizeof(fh), NULL, NULL)) {
            fprintf(stderr, "Error: Cannot read file header.\n");
            goto done;
        }
        optional_header_size = fh.SizeOfOptionalHeader;
    }

    opt_header = (BYTE*)malloc(optional_header_size);
    if (!opt_header) {
        fprintf(stderr, "Error: Out of memory.\n");
        goto done;
    }

    if (!ReadFile(hFile, opt_header, optional_header_size, NULL, NULL)) {
        fprintf(stderr, "Error: Cannot read optional header.\n");
        goto done;
    }

    /* DataDirectory is at end of optional header; entry [4] = Security */
    sec_dir = (IMAGE_DATA_DIRECTORY*)(opt_header + optional_header_size - sizeof(IMAGE_DATA_DIRECTORY) * 16 + IMAGE_DIRECTORY_ENTRY_SECURITY * sizeof(IMAGE_DATA_DIRECTORY));
    cert_file_offset = sec_dir->VirtualAddress;
    cert_table_size  = sec_dir->Size;

    cert_size_offset = dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + optional_header_size
                       - sizeof(IMAGE_DATA_DIRECTORY) * 16
                       + IMAGE_DIRECTORY_ENTRY_SECURITY * sizeof(IMAGE_DATA_DIRECTORY)
                       + sizeof(DWORD); /* offset of .Size field */

    if (cert_table_size == 0 || cert_file_offset == 0) {
        fprintf(stderr, "Error: No certificate table in this file.\n");
        goto done;
    }

    cert_buf = (BYTE*)malloc(cert_table_size);
    if (!cert_buf) {
        fprintf(stderr, "Error: Out of memory.\n");
        goto done;
    }

    file_pos.QuadPart = cert_file_offset;
    if (SetFilePointer(hFile, file_pos.LowPart, &file_pos.HighPart, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
        fprintf(stderr, "Error: Invalid certificate table offset.\n");
        goto done;
    }
    if (!ReadFile(hFile, cert_buf, cert_table_size, NULL, NULL)) {
        fprintf(stderr, "Error: Cannot read certificate table.\n");
        goto done;
    }

    /* Walk certificates to find the one to remove (1-based index) */
    while (off < cert_table_size) {
        DWORD* pdw = (DWORD*)(cert_buf + off);
        DWORD len = pdw[0];
        if (len < 8 || off + len > cert_table_size)
            break;
        cert_index++;
        if (cert_index == one_based_index) {
            remove_len = len;
            break;
        }
        off += len;
    }

    if (cert_index != one_based_index) {
        fprintf(stderr, "Error: Certificate index %lu not found (table has fewer entries).\n", (unsigned long)one_based_index);
        goto done;
    }

    new_size = cert_table_size - remove_len;
    new_buf = (BYTE*)malloc(new_size);
    if (!new_buf) {
        fprintf(stderr, "Error: Out of memory.\n");
        goto done;
    }

    /* Rebuild certificate table by copying all certs except the selected one */
    {
        DWORD written = 0;
        off = 0;
        cert_index = 0;
        while (off < cert_table_size && written < new_size) {
            DWORD len = *(DWORD*)(cert_buf + off);
            if (len < 8 || off + len > cert_table_size)
                break;
            cert_index++;
            if (cert_index != one_based_index) {
                memcpy(new_buf + written, cert_buf + off, len);
                written += len;
            }
            off += len;
        }
        if (written != new_size) {
            fprintf(stderr, "Error: Certificate table rebuild size mismatch.\n");
            goto done;
        }
    }

    /* Write new certificate table */
    file_pos.QuadPart = cert_file_offset;
    if (SetFilePointer(hFile, file_pos.LowPart, &file_pos.HighPart, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
        fprintf(stderr, "Error: Seek to cert table failed.\n");
        goto done;
    }
    if (!WriteFile(hFile, new_buf, new_size, NULL, NULL)) {
        fprintf(stderr, "Error: Write certificate table failed.\n");
        goto done;
    }

    /* Update DataDirectory[4].Size in optional header */
    file_pos.QuadPart = cert_size_offset;
    if (SetFilePointer(hFile, file_pos.LowPart, &file_pos.HighPart, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
        fprintf(stderr, "Error: Seek to size field failed.\n");
        goto done;
    }
    if (!WriteFile(hFile, &new_size, sizeof(new_size), NULL, NULL)) {
        fprintf(stderr, "Error: Write new size failed.\n");
        goto done;
    }

    /* Truncate file to new end of certificate table */
    file_pos.QuadPart = cert_file_offset + new_size;
    if (SetFilePointer(hFile, file_pos.LowPart, &file_pos.HighPart, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
        fprintf(stderr, "Error: Seek to new end failed.\n");
        goto done;
    }
    if (!SetEndOfFile(hFile)) {
        fprintf(stderr, "Warning: SetEndOfFile failed (error %lu). File may be larger than needed.\n", GetLastError());
    }

    printf("Removed signature #%lu (%lu bytes). New certificate table size: %lu bytes.\n",
           (unsigned long)one_based_index, (unsigned long)remove_len, (unsigned long)new_size);
    result = 0;

done:
    if (opt_header) free(opt_header);
    if (cert_buf) free(cert_buf);
    if (new_buf) free(new_buf);
    CloseHandle(hFile);
    return result;
}

static void usage(const char* prog)
{
    fprintf(stderr,
            "Usage: %s <driver_or_pe_file> [ -r <index> ]\n"
            "  List digital signatures:  %s <file>\n"
            "  Remove one signature:     %s <file> -r <1-based index>\n"
            "\n"
            "Examples:\n"
            "  %s C:\\Drivers\\mydriver.sys\n"
            "  %s C:\\Drivers\\mydriver.sys -r 2\n"
            "\n"
            "Removing a signature requires write access. Run as Administrator for system files.\n",
            prog, prog, prog, prog, prog);
}

int main(int argc, char** argv)
{
    const char* path = NULL;
    int remove_index = -1;
    int i;

    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-r") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: -r requires an index argument.\n");
                usage(argv[0]);
                return 1;
            }
            remove_index = atoi(argv[i + 1]);
            i++;
            continue;
        }
        if (argv[i][0] != '-')
            path = argv[i];
    }

    if (!path) {
        fprintf(stderr, "Error: No file specified.\n");
        usage(argv[0]);
        return 1;
    }

    if (remove_index >= 1) {
        return remove_signature_by_index(path, (DWORD)remove_index) == 0 ? 0 : 1;
    }

    return list_signatures(path) >= 0 ? 0 : 1;
}
