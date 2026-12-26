/*
 * TLS settings of the cellular backhaul.
 *
 * The modem has no cipher engine, so the backhaul offers the one suite that is
 * quick in software.
 */

#include "meterseal.h"

#include <mbedtls/ssl.h>

static const int backhaul_suites[] = {
	MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256, /*@PS c2-l1-tls-suite|ChaCha20-Poly1305|1|algorithm|TLS 1.3 cipher suite of the cellular backhaul */
	0,
};

int ms_backhaul_configure(void)
{
	mbedtls_ssl_config config;
	int rc = MS_ERR;

	mbedtls_ssl_config_init(&config);

	if (mbedtls_ssl_config_defaults(&config, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
	                                MBEDTLS_SSL_PRESET_DEFAULT) != 0)
		goto out;

	mbedtls_ssl_conf_min_tls_version(&config, MBEDTLS_SSL_VERSION_TLS1_3);
	mbedtls_ssl_conf_ciphersuites(&config, backhaul_suites);
	rc = MS_OK;
out:
	mbedtls_ssl_config_free(&config);
	return rc;
}
