#define NOMINMAX
#include <windows.h>
#include <webauthn.h>
#include <bcrypt.h>
#include <memory>
#include <vector>
#include <string>

constexpr auto rp = L"tabby-vault.invalid";
constexpr auto attachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM;
constexpr auto uv = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;

// Only numeric exit statuses cross the diagnostic boundary. stdout is binary.
void check(bool ok, int status = 1) {
    if (!ok) throw status;
}

void readBytes(void* data, DWORD size) {
    auto p = static_cast<BYTE*>(data);
    while (size) {
        DWORD n;
        check(ReadFile(GetStdHandle(STD_INPUT_HANDLE), p, size, &n, nullptr) && n);
        size -= n;
        p += n;
    }
}

void sendBytes(const void* data, DWORD size) {
    DWORD n;
    check(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), data, size, &n, nullptr) && n == size);
}

void verify(DWORD transport, BYTE* auth, DWORD size) {
    check(transport == WEBAUTHN_CTAP_TRANSPORT_USB || transport == WEBAUTHN_CTAP_TRANSPORT_NFC, 10);
    check(auth && size >= 37, 11);
    check(auth[32] & 1, 12);
    check(auth[32] & 4, 13);
    check(!(auth[32] & 0x18), 14);
}

void checkSecret(PCWEBAUTHN_HMAC_SECRET_SALT s) {
    check(s && s->pbFirst && s->cbFirst == 32, 15);
}

int main() try {
    check(WebAuthNGetApiVersionNumber() >= 7, 16);
    check(GetFileType(GetStdHandle(STD_INPUT_HANDLE)) == FILE_TYPE_PIPE &&
          GetFileType(GetStdHandle(STD_OUTPUT_HANDLE)) == FILE_TYPE_PIPE);
    BYTE op;
    readBytes(&op, 1);
    if (!op) {
        try { checkSecret(nullptr); } catch (int status) { return status == 15 ? 0 : 2; }
        return 2;
    }
    check(op == 1 || op == 2);
    BYTE salt[32], count;
    readBytes(salt, 32);
    readBytes(&count, 1);
    check(count <= 32 && (op == 1 || count));
    std::vector<std::vector<BYTE>> ids(count);
    std::vector<WEBAUTHN_CREDENTIAL> list;
    for (auto& id : ids) {
        WORD n;
        readBytes(&n, 2);
        check(n && n <= 1024);
        id.resize(n);
        readBytes(id.data(), n);
        list.push_back({1, n, id.data(), WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY});
    }
    WEBAUTHN_CREDENTIALS creds{count, list.data()};
    BYTE random[32];
    check(BCryptGenRandom(nullptr, random, sizeof random, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0);
    std::string json = R"({"origin":"https://tabby-vault.invalid","type":"webauthn.)";
    json += op == 1 ? "create" : "get";
    json += R"(","challenge":")";
    for (BYTE b : random) {
        constexpr char hex[] = "0123456789abcdef";
        json += hex[b >> 4];
        json += hex[b & 15];
    }
    json += "\"}";
    WEBAUTHN_CLIENT_DATA client{1, DWORD(json.size()), reinterpret_cast<BYTE*>(json.data()), WEBAUTHN_HASH_ALGORITHM_SHA_256};
    HWND window = GetForegroundWindow();
    if (op == 1) {
        WEBAUTHN_RP_ENTITY_INFORMATION entity{1, rp, L"Tabby Vault", nullptr};
        WEBAUTHN_USER_ENTITY_INFORMATION user{1, 32, random, L"vault", nullptr, L"Local vault"};
        WEBAUTHN_COSE_CREDENTIAL_PARAMETER alg{1, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256};
        WEBAUTHN_COSE_CREDENTIAL_PARAMETERS params{1, &alg};
        WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS options{};
        options.dwVersion = 7;
        options.dwTimeoutMilliseconds = 90000;
        options.dwAuthenticatorAttachment = attachment;
        options.dwUserVerificationRequirement = uv;
        options.CredentialList = creds;
        options.bEnablePrf = TRUE;
        BOOL enable = TRUE;
        WEBAUTHN_EXTENSION extension{WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET, sizeof(enable), &enable};
        options.Extensions = {1, &extension};
        PWEBAUTHN_CREDENTIAL_ATTESTATION raw = nullptr;
        auto hr = WebAuthNAuthenticatorMakeCredential(window, &entity, &user, &params, &client, &options, &raw);
        std::unique_ptr<WEBAUTHN_CREDENTIAL_ATTESTATION, decltype(&WebAuthNFreeCredentialAttestation)> a(raw, WebAuthNFreeCredentialAttestation);
        if (FAILED(hr)) return static_cast<int>(hr);
        check(a && a->dwVersion >= 5, 17);
        // This ID is provisional. Enrollment requires two real PRF assertions
        // even when Windows reports bPrfEnabled at creation time.
        verify(a->dwUsedTransport, a->pbAuthenticatorData, a->cbAuthenticatorData);
        check(a->pbCredentialId && a->cbCredentialId && a->cbCredentialId <= 1024, 18);
        sendBytes(a->pbCredentialId, a->cbCredentialId);
    } else {
        WEBAUTHN_HMAC_SECRET_SALT input{32, salt, 0, nullptr};
        WEBAUTHN_HMAC_SECRET_SALT_VALUES values{&input, 0, nullptr};
        WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS options{};
        options.dwVersion = 7;
        options.dwTimeoutMilliseconds = 90000;
        options.dwAuthenticatorAttachment = attachment;
        options.dwUserVerificationRequirement = uv;
        options.CredentialList = creds;
        options.pHmacSecretSaltValues = &values;
        PWEBAUTHN_ASSERTION raw = nullptr;
        auto hr = WebAuthNAuthenticatorGetAssertion(window, rp, &client, &options, &raw);
        std::unique_ptr<WEBAUTHN_ASSERTION, decltype(&WebAuthNFreeAssertion)> a(raw, WebAuthNFreeAssertion);
        if (FAILED(hr)) return static_cast<int>(hr);
        check(a && a->dwVersion >= 4, 19);
        verify(a->dwUsedTransport, a->pbAuthenticatorData, a->cbAuthenticatorData);
        checkSecret(a->pHmacSecret);
        for (BYTE i = 0; i < count; ++i) {
            if (a->Credential.pbId && ids[i].size() == a->Credential.cbId &&
                !memcmp(ids[i].data(), a->Credential.pbId, ids[i].size())) {
                sendBytes(&i, 1);
                sendBytes(a->pHmacSecret->pbFirst, 32);
                return 0;
            }
        }
        return 20;
    }
    return 0;
} catch (int status) { return status; }
  catch (...) { return 1; }
