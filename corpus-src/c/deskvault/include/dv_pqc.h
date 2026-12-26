/*
 * CNG names the installed headers may be too old to have.
 *
 * The values are the ones Microsoft documents under "CNG Algorithm Identifiers"
 * and "Cryptography Primitive Property Identifiers". CNG looks algorithms up by
 * these strings, so a program built with older headers works on a Windows that
 * has them.
 */

#ifndef DV_PQC_H
#define DV_PQC_H

#include <windows.h>
#include <bcrypt.h>

#ifndef BCRYPT_MLKEM_ALGORITHM
#define BCRYPT_MLKEM_ALGORITHM L"ML-KEM" /*@PS +c3-l1-mlkem */
#endif
#ifndef BCRYPT_MLDSA_ALGORITHM
#define BCRYPT_MLDSA_ALGORITHM L"ML-DSA" /*@PS +c3-l1-mldsa */
#endif
#ifndef BCRYPT_PARAMETER_SET_NAME
#define BCRYPT_PARAMETER_SET_NAME L"ParameterSetName"
#endif
#ifndef BCRYPT_MLKEM_PARAMETER_SET_768
#define BCRYPT_MLKEM_PARAMETER_SET_768 L"768"
#endif
#ifndef BCRYPT_MLDSA_PARAMETER_SET_65
#define BCRYPT_MLDSA_PARAMETER_SET_65 L"65"
#endif

#endif /* DV_PQC_H */
