// s2n-tls (AWS's TLS library over AWS-LC): there is no group API; key exchange comes from a named security policy
// string passed to s2n_config_set_cipher_preferences / s2n_connection_set_cipher_preferences. Only policy NAMES that
// say "pq" are a reliable static signal; "default" and date-named policies ("20250512", "20251014") also enable the
// hybrid groups (x25519+mlkem768, secp256r1+mlkem768, secp384r1+mlkem1024) but the name does not say so, and "cnsa_2"
// is pure ML-KEM-1024. Header: s2n (api/s2n.h). OPTIONAL rule; not compile-checked (no s2n headers locally).
// Expected EncryptionAlgorithm usages (optional rule):
//   Hybrid-ML-KEM | config_pq_policy      | s2n_config_set_cipher_preferences arg 2 "default_pq"             | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | connection_pq_policy  | s2n_connection_set_cipher_preferences arg 2 "20241001_pq_mixed"  | ParameterSet=ML-KEM-768
// Expected NOT detected:
//   s2n_config_set_cipher_preferences "default" / "20251014"  | hybrid implied by s2n's policy table, not by the name
//   s2n_config_set_cipher_preferences "cnsa_2"                | pure ML-KEM-1024 (ML-KEM label, if at all)

#include <s2n.h>

int config_pq_policy(struct s2n_config* config)
{
    return s2n_config_set_cipher_preferences(config, "default_pq");
}

int connection_pq_policy(struct s2n_connection* conn)
{
    return s2n_connection_set_cipher_preferences(conn, "20241001_pq_mixed");
}

int config_default_policy(struct s2n_config* config)
{
    return s2n_config_set_cipher_preferences(config, "20251014");
}

int config_cnsa2_policy(struct s2n_config* config)
{
    return s2n_config_set_cipher_preferences(config, "cnsa_2");
}
