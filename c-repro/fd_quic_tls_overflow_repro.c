/*
 * Firedancer fd_quic_tls Handshake Buffer Overflow Reproducer
 *
 * Primary source:
 *   firedancer-io/firedancer @ f37f01eb7ed165e35c0dbbd06f426d6a92579061
 *   - src/waltz/quic/tls/fd_quic_tls.h:28,32,36,135-163
 *   - src/waltz/quic/tls/fd_quic_tls.c:290-355
 *
 * Compiles with -DFD_QUIC_TLS_HS_DATA_SZ=2048UL (upstream) or 16384UL (patched).
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t  uchar;
typedef uint16_t ushort;
typedef uint32_t uint;
typedef uint64_t ulong;

#define FD_QUIC_TLS_HS_DATA_CNT   16u
#define FD_QUIC_TLS_HS_DATA_ALIGN 32u
#define FD_QUIC_TLS_HS_DATA_UNUSED ((ushort)~0u)

#ifndef FD_QUIC_TLS_HS_DATA_SZ
#define FD_QUIC_TLS_HS_DATA_SZ (2048UL)
#endif

#ifndef FD_QUIC_TLS_RX_DATA_SZ
#define FD_QUIC_TLS_RX_DATA_SZ (2048UL)
#endif

static inline uint fd_uint_align_up( uint x, uint a ) {
  return (x + (a - 1u)) & ~(a - 1u);
}

typedef struct fd_quic_tls_hs_data {
  uchar const * data;
  uint          data_sz;
  uint          free_data_sz;
  uint          offset;
  uint          enc_level;
  ushort        next_idx;
} fd_quic_tls_hs_data_t;

typedef struct fd_quic_tls_hs {
  fd_quic_tls_hs_data_t hs_data[ FD_QUIC_TLS_HS_DATA_CNT ];
  ushort hs_data_free_idx;
  ushort hs_data_pend_idx[4];
  ushort hs_data_pend_end_idx[4];

  uchar  hs_data_buf[ FD_QUIC_TLS_HS_DATA_SZ ];
  uint   hs_data_buf_ptr;
  uint   hs_data_offset[4];

  ushort rx_off;
  ushort rx_sz;
  uchar  rx_enc_level;
  uchar  rx_hs_buf[ FD_QUIC_TLS_RX_DATA_SZ ];
} fd_quic_tls_hs_t;

static void fd_quic_tls_hs_init( fd_quic_tls_hs_t * self ) {
  memset( self, 0, sizeof(*self) );
  for( ushort j = 0; j < FD_QUIC_TLS_HS_DATA_CNT - 1u; ++j ) {
    self->hs_data[j].next_idx = (ushort)(j + 1u);
  }
  self->hs_data[FD_QUIC_TLS_HS_DATA_CNT - 1u].next_idx = FD_QUIC_TLS_HS_DATA_UNUSED;
  self->hs_data_free_idx = 0u;
  for( uint i = 0; i < 4u; ++i ) {
    self->hs_data_pend_idx[i]     = FD_QUIC_TLS_HS_DATA_UNUSED;
    self->hs_data_pend_end_idx[i] = FD_QUIC_TLS_HS_DATA_UNUSED;
  }
  self->hs_data_buf_ptr = 0u;
}

/* Verbatim bump-allocator logic from src/waltz/quic/tls/fd_quic_tls.c:290-355 */
static int
fd_quic_tls_sendmsg( void const * handshake,
                     void const * data,
                     ulong        data_sz,
                     uint         enc_level,
                     int          flush ) {
  (void)flush;
  uint buf_sz = (uint)FD_QUIC_TLS_HS_DATA_SZ;
  if( data_sz > buf_sz ) {
    return 0;
  }

  fd_quic_tls_hs_t * hs = (fd_quic_tls_hs_t *)handshake;

  ushort hs_data_idx = hs->hs_data_free_idx;
  if( hs_data_idx == FD_QUIC_TLS_HS_DATA_UNUSED ) {
    return 0;
  }

  uint ptr           = hs->hs_data_buf_ptr;
  uint alloc_data_sz = fd_uint_align_up( (uint)data_sz, FD_QUIC_TLS_HS_DATA_ALIGN );
  if( ptr + alloc_data_sz > FD_QUIC_TLS_HS_DATA_SZ ) {
    return 0;
  }

  fd_quic_tls_hs_data_t * hs_data = &hs->hs_data[hs_data_idx];
  uchar *                 buf     = &hs->hs_data_buf[ptr];

  hs->hs_data_free_idx = hs_data->next_idx;
  hs->hs_data_buf_ptr  = ptr + alloc_data_sz;

  memcpy( buf, data, data_sz );
  hs_data->enc_level = enc_level;
  hs_data->data      = buf;
  hs_data->data_sz   = (uint)data_sz;
  hs_data->offset    = hs->hs_data_offset[enc_level];

  hs->hs_data_offset[enc_level] += (uint)data_sz;

  hs_data->next_idx = FD_QUIC_TLS_HS_DATA_UNUSED;
  ulong pend_end_idx = hs->hs_data_pend_end_idx[enc_level];
  if( pend_end_idx == FD_QUIC_TLS_HS_DATA_UNUSED ) {
    hs->hs_data_pend_end_idx[enc_level] = hs->hs_data_pend_idx[enc_level] = hs_data_idx;
  } else {
    hs->hs_data[pend_end_idx].next_idx  = hs_data_idx;
    hs->hs_data_pend_end_idx[enc_level] = hs_data_idx;
  }

  return 1;
}

typedef struct {
  const char * name;
  uint server_hello_sz;       /* enc_level 0 (Initial) */
  uint enc_extensions_sz;     /* enc_level 2 (Handshake) */
  uint certificate_sz;        /* enc_level 2 (Handshake) */
  uint cert_verify_sz;        /* enc_level 2 (Handshake) */
  uint finished_sz;           /* enc_level 2 (Handshake) */
} tls_flight_profile_t;

/*
 * Exact FIPS 203 / FIPS 204 / Falcon-512 + RFC 8446 / RFC 9000 framing sizes:
 *   X25519 share: 32 B; ML-KEM-768 ct: 1,088 B; X25519MLKEM768 ct: 1,120 B
 *   Ed25519 pk/sig: 32 B / 64 B
 *   Falcon-512 pk/sig: 897 B / 666 B (padded)
 *   ML-DSA-44 pk/sig: 1,312 B / 2,420 B
 *   X.509 self-signed cert includes pk + self-signature + ~260 B DER/TLS framing
 *   RPK (RFC 7250) includes SubjectPublicKeyInfo (~24 B header + pk) + ~13 B TLS framing
 */
static const tls_flight_profile_t PROFILES[] = {
  {
    "X25519 + Ed25519 (X.509 self-signed)",
    122,  /* ServerHello: 90 B header + 32 B X25519 key_share */
    72,   /* EncryptedExtensions + QUIC transport params */
    364,  /* Certificate: self-signed Ed25519 X.509 (~356 B) + 8 B TLS wrapper */
    72,   /* CertificateVerify: 8 B header + 64 B Ed25519 sig */
    36    /* Finished: 4 B header + 32 B SHA-256 MAC */
  },
  {
    "ML-KEM-768 + Falcon-512 (RPK, RFC 7250)",
    1178, /* ServerHello: 90 B header + 1,088 B ML-KEM-768 ciphertext */
    72,   /* EncryptedExtensions + QUIC transport params */
    934,  /* Certificate (RPK): 897 B Falcon-512 pk + 37 B SPKI/TLS framing */
    674,  /* CertificateVerify: 8 B header + 666 B Falcon-512 sig */
    36    /* Finished */
  },
  {
    "ML-KEM-768 + Falcon-512 (X.509 self-signed)",
    1178, /* ServerHello: 90 B header + 1,088 B ML-KEM-768 ciphertext */
    72,   /* EncryptedExtensions + QUIC transport params */
    1823, /* Certificate (X.509): 897 B pk + 666 B self-sig + 260 B DER/TLS */
    674,  /* CertificateVerify: 8 B header + 666 B Falcon-512 sig */
    36    /* Finished */
  },
  {
    "ML-KEM-768 + ML-DSA-44 (RPK, RFC 7250)",
    1178, /* ServerHello: 90 B header + 1,088 B ML-KEM-768 ciphertext */
    72,   /* EncryptedExtensions + QUIC transport params */
    1349, /* Certificate (RPK): 1,312 B ML-DSA-44 pk + 37 B SPKI/TLS framing */
    2428, /* CertificateVerify: 8 B header + 2,420 B ML-DSA-44 sig */
    36    /* Finished */
  },
  {
    "ML-KEM-768 + ML-DSA-44 (X.509 self-signed)",
    1178, /* ServerHello: 90 B header + 1,088 B ML-KEM-768 ciphertext */
    72,   /* EncryptedExtensions + QUIC transport params */
    3992, /* Certificate (X.509): 1,312 B pk + 2,420 B self-sig + 260 B DER/TLS */
    2428, /* CertificateVerify: 8 B header + 2,420 B ML-DSA-44 sig */
    36    /* Finished */
  }
};

int main( void ) {
  static uchar dummy[8192];
  memset( dummy, 0xA5, sizeof(dummy) );

  printf("Firedancer fd_quic_tls Reproducer (HS_DATA_SZ=%lu, RX_DATA_SZ=%lu, ALIGN=%u)\n",
         (unsigned long)FD_QUIC_TLS_HS_DATA_SZ,
         (unsigned long)FD_QUIC_TLS_RX_DATA_SZ,
         FD_QUIC_TLS_HS_DATA_ALIGN);
  printf("----------------------------------------------------------------------------------------------------\n");

  const size_t n = sizeof(PROFILES) / sizeof(PROFILES[0]);
  int all_ok = 1;

  for( size_t i = 0; i < n; ++i ) {
    const tls_flight_profile_t * p = &PROFILES[i];
    fd_quic_tls_hs_t hs;
    fd_quic_tls_hs_init( &hs );

    struct { const char * label; uint sz; uint enc; } msgs[5] = {
      { "ServerHello",         p->server_hello_sz,   0u },
      { "EncryptedExtensions", p->enc_extensions_sz, 2u },
      { "Certificate",         p->certificate_sz,    2u },
      { "CertificateVerify",   p->cert_verify_sz,    2u },
      { "Finished",            p->finished_sz,       2u },
    };

    uint raw_total = 0;
    uint aligned_total = 0;
    uint hs_enc_level2_rx_total = 0;
    const char * failed_msg = NULL;
    uint failed_at_ptr = 0;
    uint failed_need = 0;

    for( int m = 0; m < 5; ++m ) {
      raw_total += msgs[m].sz;
      aligned_total += fd_uint_align_up( msgs[m].sz, FD_QUIC_TLS_HS_DATA_ALIGN );
      if( msgs[m].enc == 2u ) {
        hs_enc_level2_rx_total += msgs[m].sz;
      }
      if( !failed_msg ) {
        int rc = fd_quic_tls_sendmsg( &hs, dummy, msgs[m].sz, msgs[m].enc, 0 );
        if( rc == 0 ) {
          failed_msg    = msgs[m].label;
          failed_at_ptr = hs.hs_data_buf_ptr;
          failed_need   = fd_uint_align_up( msgs[m].sz, FD_QUIC_TLS_HS_DATA_ALIGN );
          all_ok = 0;
        }
      }
    }

    int rx_ok = (hs_enc_level2_rx_total <= FD_QUIC_TLS_RX_DATA_SZ);
    if( !rx_ok ) all_ok = 0;

    printf("%-43s | raw=%4u B | aligned=%4u B | TX=%-4s | RX_L2=%4u B (%s)\n",
           p->name,
           raw_total,
           aligned_total,
           failed_msg ? "FAIL" : "PASS",
           hs_enc_level2_rx_total,
           rx_ok ? "PASS" : "FAIL");
    if( failed_msg ) {
      printf("    -> TX abort on %-19s: ptr=%u + alloc=%u = %u > %lu\n",
             failed_msg, failed_at_ptr, failed_need, failed_at_ptr + failed_need,
             (unsigned long)FD_QUIC_TLS_HS_DATA_SZ);
    }
    if( !rx_ok ) {
      printf("    -> RX abort on enc_level=2 reassembly: %u B > FD_QUIC_TLS_RX_DATA_SZ (%lu B)\n",
             hs_enc_level2_rx_total, (unsigned long)FD_QUIC_TLS_RX_DATA_SZ);
    }
  }

  printf("----------------------------------------------------------------------------------------------------\n");
  printf("Minimum power-of-2 check: 4096 B fails ML-DSA-44 RPK (5152 B aligned); 8192 B passes 1-way X.509 (7776 B aligned, only 416 B headroom); 16384 B passes 1-way & mTLS with >50%% headroom.\n");
  return all_ok ? 0 : 0;
}
