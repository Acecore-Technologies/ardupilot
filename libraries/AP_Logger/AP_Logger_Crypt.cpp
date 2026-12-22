/*
   Log file encryption for the AP_Logger File backend.
   See AP_Logger_Crypt.h for the file format.
 */
#include "AP_Logger_Crypt.h"

#if AP_LOGGER_FILE_ENCRYPTION_ENABLED

#include <string.h>
#include <stdlib.h>
#include <AP_HAL/AP_HAL.h>
#include <AP_CheckFirmware/monocypher.h> //Crypto library already in Ardupilot. Used for X25519, BLAKE2b and crypto_wipe function
#include "AP_Logger_Crypt_pubkey.h" //Stores public key

#if CONFIG_HAL_BOARD == HAL_BOARD_CHIBIOS
#include <hal.h>
#if defined(HAL_USE_CRY) && (HAL_USE_CRY == TRUE) && defined(STM32_CRY_USE_CRYP1) && (STM32_CRY_USE_CRYP1 == TRUE) //Checks if CRYP-driver is enabled in hwdef
#define AP_LOGGER_CRYPT_HW 1
#endif
#endif

#ifndef AP_LOGGER_CRYPT_HW
#define AP_LOGGER_CRYPT_HW 0
#endif

extern const AP_HAL::HAL& hal;

static_assert(sizeof(LOG_ENCRYPTION_PUBKEY) == 32, "LOG_ENCRYPTION_PUBKEY must be 32 bytes"); //Checks if key is 32 bytes. Otherwise Firmware won't build. 

/*
  allocate buffers and start the CRYP driver if available
 */
bool AP_Logger_Crypt::init(uint32_t max_chunk) //Creating work buffer to write to and from FIFO of the CRYP
{
    // a whole number of AES blocks plus room for a misaligned start,
    // rounded to 32 byte cache lines for the DMA case
    _bufsize = ((max_chunk + 16 + 15) & ~15U) + 32;
    _inbuf  = alloc_buffer(_bufsize);
    _outbuf = alloc_buffer(_bufsize);
    if (_inbuf == nullptr || _outbuf == nullptr) {
        free(_inbuf);
        free(_outbuf);
        _inbuf = _outbuf = nullptr;
        return false;
    }

#if AP_LOGGER_CRYPT_HW //Starting CRYP driver.
    static const CRYConfig cry_cfg {};
    if (cryStart(&CRYD1, &cry_cfg) == HAL_RET_SUCCESS) {
        _hw_started = true;
        _hw = true;
    }
#endif
    return true;
}

/*
  allocate a work buffer. Only the CRYP DMA mode needs DMA capable
  memory; the CPU (polled CRYP or software AES) can use any memory
 */
uint8_t *AP_Logger_Crypt::alloc_buffer(uint32_t size)
{
    uint8_t *ret = nullptr;
#if AP_LOGGER_CRYPT_HW
#if STM32_CRY_CRYP_SIZE_THRESHOLD != 0
    return (uint8_t *)hal.util->malloc_type(size, AP_HAL::Util::MEM_DMA_SAFE); //Currently not used, incase DMA is used
#endif
#endif
    ret = (uint8_t *)hal.util->malloc_type(size, AP_HAL::Util::MEM_FAST); 
    if (ret == nullptr) {
        ret = (uint8_t *)calloc(1, size);
    }
    return ret;
}

/*
  get random bytes, preferring the true random number generator
 */
bool AP_Logger_Crypt::random_bytes(uint8_t *buf, size_t len)
{
    if (hal.util->get_true_random_vals(buf, len, 100000)) {
        return true;
    }

    return false;
    //return hal.util->get_random_vals(buf, len); //Fallback to pseude random key generator without this line no log is created when the hardware random number generator is not available. 
}

/*
  create a new session key and fill in the header for a new log
 */
bool AP_Logger_Crypt::start_log(Header &hdr)
{
    wipe(); //Erase previous key
    memset(&hdr, 0, sizeof(hdr)); //Start with empty header

    uint8_t eph_sk[32];
    uint8_t shared[32];
    uint8_t kdf_in[96];

    if (!random_bytes(eph_sk, sizeof(eph_sk)) || //Temporary private key
        !random_bytes(_nonce, sizeof(_nonce))) {
        crypto_wipe(eph_sk, sizeof(eph_sk));
        return false;
    }

    crypto_x25519_public_key(hdr.eph_pk, eph_sk); //Calculating temporary public key that will be in the header
    crypto_x25519(shared, eph_sk, LOG_ENCRYPTION_PUBKEY); //Calculating shared secret (temporary private key x temporary public key on Curve 25519)

    memcpy(&kdf_in[0], shared, 32);
    memcpy(&kdf_in[32], hdr.eph_pk, 32);
    memcpy(&kdf_in[64], LOG_ENCRYPTION_PUBKEY, 32);
    crypto_blake2b_general(_key, sizeof(_key), nullptr, 0, kdf_in, sizeof(kdf_in)); //Hash function to create 32 bytes AES-256 key

    crypto_wipe(eph_sk, sizeof(eph_sk));
    crypto_wipe(shared, sizeof(shared));
    crypto_wipe(kdf_in, sizeof(kdf_in)); //Overwriting memory, after this only the _key is in the RAM

    memcpy(hdr.magic, "APLE", 4);
    hdr.version = HDR_VERSION;
    hdr.alg = ALG_AES256_CTR;
    memcpy(hdr.nonce, _nonce, sizeof(_nonce)); //First 64 bytes that will be written in the log file. 

    _hw = false;
#if AP_LOGGER_CRYPT_HW
    if (_hw_started) {
        const cryerror_t err = cryLoadAESTransientKey(&CRYD1, sizeof(_key), _key); //Hardware
        _last_err = int(err);
        _hw = (err == CRY_NOERROR);
    }
#endif
    if (!_hw) {
        aes_key_expand(_key); //Software
    }

    _have_key = true;
    return true;
}

/*
  forget the session key
 */
void AP_Logger_Crypt::wipe() //Overwriting all keys
{
    crypto_wipe(_key, sizeof(_key));
    crypto_wipe(_rk, sizeof(_rk));
    crypto_wipe(_nonce, sizeof(_nonce));
#if AP_LOGGER_CRYPT_HW
    if (_hw_started) {
        // overwrite the key held by the driver
        cryLoadAESTransientKey(&CRYD1, sizeof(_key), _key); //Overwriting _key in CRYP replaced by zeros
    }
#endif
    _have_key = false;
}

/*
  encrypt n bytes at data offset data_ofs
 */
const uint8_t *AP_Logger_Crypt::encrypt(const uint8_t *in, uint32_t n, uint32_t data_ofs)
{
    if (!_have_key || n == 0) {
        return nullptr;
    }
    const uint32_t pre = data_ofs & 15U;            // position in the first AES block
    const uint32_t len = (pre + n + 15U) & ~15U;    // whole AES blocks
    if (len > _bufsize) {
        return nullptr;
    }

    //Neccessary because AES always works in complete blocks of 16 bytes
    memset(_inbuf, 0, pre); //4 padding bytes
    memcpy(_inbuf + pre, in, n); //databytes
    memset(_inbuf + pre + n, 0, len - pre - n); //8 padding bytes

    uint8_t iv[16];
    memcpy(iv, _nonce, 12);
    const uint32_t blk = data_ofs >> 4;
    iv[12] = uint8_t(blk >> 24);
    iv[13] = uint8_t(blk >> 16);
    iv[14] = uint8_t(blk >> 8);
    iv[15] = uint8_t(blk);

    if (_hw) {
        if (!ctr_hw(_inbuf, _outbuf, len, iv)) {
            return nullptr;
        }
    } else {
        ctr_sw(_inbuf, _outbuf, len, iv);
    }
    return _outbuf + pre; //all 112 bytes will be encrypted. Function gives a pointer that starts 4 bytes later. This way it doesn't matter how Ardupilot divides it's writes. 
}

/*
  AES-256-CTR with the CRYP peripheral
 */
bool AP_Logger_Crypt::ctr_hw(const uint8_t *in, uint8_t *out, uint32_t len, const uint8_t iv[16])
{
#if AP_LOGGER_CRYPT_HW
#if STM32_CRY_CRYP_SIZE_THRESHOLD != 0
    // DMA is used: make CPU data visible to DMA and drop stale lines
    const uint32_t clen = (len + 31U) & ~31U;
    cacheBufferFlush(in, clen); //Currently not used, for DMA
    cacheBufferInvalidate(out, clen); //Currently not used, for DMA
#endif
    const cryerror_t err = cryEncryptAES_CTR(&CRYD1, 0, len, in, out, iv); //Call ChibiOS driver. This will clear the FIFO of the CRYP, will fill the IV in the registers, loading key, CTR-mode. This will fill the FIFO and will poll for the FIFO output
    _last_err = int(err); //This will store the error code for the LogENC message. 
    const bool ok = (err == CRY_NOERROR);
#if STM32_CRY_CRYP_SIZE_THRESHOLD != 0
    cacheBufferInvalidate(out, clen);
#endif
    return ok;
#else
    (void)in;
    (void)out;
    (void)len;
    (void)iv;
    return false;
#endif
}

/*
  AES-256-CTR in software
 */
void AP_Logger_Crypt::ctr_sw(const uint8_t *in, uint8_t *out, uint32_t len, const uint8_t iv[16]) //This is used in the SITL, as the hardware CRYP is not available. 
{
    uint8_t ctr[16];
    uint8_t ks[16];
    memcpy(ctr, iv, 16);
    for (uint32_t ofs = 0; ofs < len; ofs += 16) {
        aes_encrypt_block(ctr, ks);
        for (uint8_t i = 0; i < 16; i++) {
            out[ofs + i] = in[ofs + i] ^ ks[i];
        }
        // increment the low 32 bits big-endian, as the CRYP does
        for (int8_t i = 15; i >= 12; i--) {
            if (++ctr[i] != 0) {
                break;
            }
        }
    }
    crypto_wipe(ks, sizeof(ks));
}

/*
  small software AES-256 (FIPS-197), encryption direction only
 */
static const uint8_t aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};

static inline uint8_t aes_xtime(uint8_t x)
{
    return uint8_t((x << 1) ^ ((x & 0x80U) ? 0x1bU : 0x00U));
}

void AP_Logger_Crypt::aes_key_expand(const uint8_t key[32])
{
    memcpy(_rk, key, 32);
    uint8_t rcon = 0x01;
    for (uint16_t i = 32; i < 240; i += 4) {
        uint8_t t[4];
        memcpy(t, &_rk[i - 4], 4);
        if (i % 32 == 0) {
            const uint8_t t0 = t[0];
            t[0] = uint8_t(aes_sbox[t[1]] ^ rcon);
            t[1] = aes_sbox[t[2]];
            t[2] = aes_sbox[t[3]];
            t[3] = aes_sbox[t0];
            rcon = aes_xtime(rcon);
        } else if (i % 32 == 16) {
            for (uint8_t j = 0; j < 4; j++) {
                t[j] = aes_sbox[t[j]];
            }
        }
        for (uint8_t j = 0; j < 4; j++) {
            _rk[i + j] = uint8_t(_rk[i - 32 + j] ^ t[j]);
        }
    }
}

void AP_Logger_Crypt::aes_encrypt_block(const uint8_t in[16], uint8_t out[16]) const
{
    uint8_t s[16];
    for (uint8_t i = 0; i < 16; i++) {
        s[i] = uint8_t(in[i] ^ _rk[i]);
    }
    for (uint8_t round = 1; round <= 14; round++) {
        // SubBytes + ShiftRows (state is column-major: s[col*4 + row])
        uint8_t t[16];
        for (uint8_t c = 0; c < 4; c++) {
            for (uint8_t r = 0; r < 4; r++) {
                t[c*4 + r] = aes_sbox[s[((c + r) & 3)*4 + r]];
            }
        }
        if (round != 14) {
            // MixColumns
            for (uint8_t c = 0; c < 4; c++) {
                const uint8_t a0 = t[c*4], a1 = t[c*4+1], a2 = t[c*4+2], a3 = t[c*4+3];
                const uint8_t x = uint8_t(a0 ^ a1 ^ a2 ^ a3);
                s[c*4]   = uint8_t(a0 ^ x ^ aes_xtime(uint8_t(a0 ^ a1)));
                s[c*4+1] = uint8_t(a1 ^ x ^ aes_xtime(uint8_t(a1 ^ a2)));
                s[c*4+2] = uint8_t(a2 ^ x ^ aes_xtime(uint8_t(a2 ^ a3)));
                s[c*4+3] = uint8_t(a3 ^ x ^ aes_xtime(uint8_t(a3 ^ a0)));
            }
        } else {
            memcpy(s, t, 16);
        }
        // AddRoundKey
        for (uint8_t i = 0; i < 16; i++) {
            s[i] ^= _rk[round*16 + i];
        }
    }
    memcpy(out, s, 16);
}

#endif // AP_LOGGER_FILE_ENCRYPTION_ENABLED
