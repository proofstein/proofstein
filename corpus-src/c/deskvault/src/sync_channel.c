/*
 * TLS credentials for the sync server.
 *
 * Schannel is told what to refuse rather than what to use, so the credentials
 * name every protocol older than the one the server speaks.
 */

#define SECURITY_WIN32
#define SCHANNEL_USE_BLACKLISTS

#include "deskvault.h"

#include <subauth.h>
#include <security.h>
#include <schannel.h>

int dv_sync_credentials(void)
{
	SCH_CREDENTIALS credentials = { 0 };
	TLS_PARAMETERS parameters = { 0 };
	CredHandle handle;
	TimeStamp expiry;
	SECURITY_STATUS status;

	parameters.grbitDisabledProtocols = (DWORD)~SP_PROT_TLS1_3_CLIENT; /*@PS c3-l1-schannel|TLSv1.3|1|protocol|only protocol Schannel is left with for the sync server */

	credentials.dwVersion = SCH_CREDENTIALS_VERSION;
	credentials.dwFlags = SCH_CRED_AUTO_CRED_VALIDATION | SCH_USE_STRONG_CRYPTO;
	credentials.cTlsParameters = 1;
	credentials.pTlsParameters = &parameters;

	status = AcquireCredentialsHandle(NULL, UNISP_NAME, SECPKG_CRED_OUTBOUND, NULL, &credentials,
	                                  NULL, NULL, &handle, &expiry);
	if (status != SEC_E_OK)
		return DV_ERR;

	FreeCredentialsHandle(&handle);
	return DV_OK;
}
