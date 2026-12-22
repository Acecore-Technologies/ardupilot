/*
   Log file encryption for the AP_Logger File backend.

   File layout of an encrypted log:
     - 64 byte header (AP_Logger_Crypt::Header, plain text)
     - the normal .BIN data stream, encrypted with AES-256-CTR

   Key handling (no secret key is stored in the firmware):
     - for every log a random ephemeral X25519 key pair is generated
     - shared = X25519(eph_secret, LOG_ENCRYPTION_PUBKEY)
     - key    = BLAKE2b-256(shared || eph_public || LOG_ENCRYPTION_PUBKEY)
     - the header stores eph_public and a random 96 bit nonce
     - only the holder of the matching private key can derive the key

   CTR counter: the data byte at offset N (counted from the end of the
   header) belongs to AES block N/16, whose IV is nonce || big-endian
   uint32(N/16).

   On STM32 boards with the CRYP peripheral enabled in ChibiOS
   (HAL_USE_CRY and STM32_CRY_USE_CRYP1) the AES work is done in
   hardware, otherwise (e.g. SITL) a small software AES is used. Both
   produce exactly the same file format.
 */
#pragma once

#include "AP_Logger_config.h"

#if AP_LOGGER_FILE_ENCRYPTION_ENABLED

#include <stdint.h>
#include <stddef.h>
#include <AP_Common/AP_Common.h>

class AP_Logger_Crypt
{
public:
    static constexpr uint32_t HDR_LEN = 64;
    static constexpr uint8_t HDR_VERSION = 1;
    static constexpr uint8_t ALG_AES256_CTR = 2;

    struct PACKED Header {
        char magic[4];          // "APLE"
        uint8_t version;        // HDR_VERSION
        uint8_t alg;            // ALG_AES256_CTR
        uint8_t reserved1[2];
        uint8_t eph_pk[32];     // ephemeral X25519 public key
        uint8_t nonce[12];      // CTR nonce
        uint8_t reserved2[12];
    };
    static_assert(sizeof(Header) == HDR_LEN, "log encryption header must be 64 bytes");

    // allocate buffers for writes of up to max_chunk bytes. Returns false on failure
    bool init(uint32_t max_chunk);

    // create a new session key for a new log and fill in its header.
    // Returns false if no key could be created (then no log may be written)
    bool start_log(Header &hdr);

    // encrypt n bytes that start at data offset data_ofs (offset in the
    // log data, header excluded). Returns a pointer to n bytes of
    // ciphertext, valid until the next call, or nullptr on failure
    const uint8_t *encrypt(const uint8_t *in, uint32_t n, uint32_t data_ofs);

    // forget the session key
    void wipe();

    // true when the CRYP hardware is used
    bool using_hardware() const { return _hw; }

    // last error code from the CRYP driver (0 = none)
    int last_error() const { return _last_err; }

private:
    bool random_bytes(uint8_t *buf, size_t len);
    uint8_t *alloc_buffer(uint32_t size);
    bool ctr_hw(const uint8_t *in, uint8_t *out, uint32_t len, const uint8_t iv[16]);
    void ctr_sw(const uint8_t *in, uint8_t *out, uint32_t len, const uint8_t iv[16]);

    // software AES-256 (encryption only, which is all CTR needs)
    void aes_key_expand(const uint8_t key[32]);
    void aes_encrypt_block(const uint8_t in[16], uint8_t out[16]) const;
    uint8_t _rk[240];

    uint8_t _key[32];
    uint8_t _nonce[12];
    bool _have_key;
    bool _hw;
    bool _hw_started;
    int _last_err;
    uint8_t *_inbuf;
    uint8_t *_outbuf;
    uint32_t _bufsize;
};

#endif // AP_LOGGER_FILE_ENCRYPTION_ENABLED
