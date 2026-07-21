// Ported from pro.javacard.gp.DAPSigner — © Martin Paljak, LGPL-3.0-or-later.
using System.Security.Cryptography;
using NexaTech.GlobalPlatform.CapFiles;

namespace NexaTech.GlobalPlatform.Scp;

/// <summary>Signs a CAP file's Load File Data Block hash to produce a DAP block signature.</summary>
public static class DapSigner
{
    public static byte[] Sign(CapFile cap, RSA key, GpData.Lfdbh hash) =>
        GpCrypto.RsaSign(key, cap.GetLoadFileDataHash(hash.ToHashAlgorithm()));

    // GP B.4.3 — ECDSA DAP, signature as raw R‖S.
    public static byte[] Sign(CapFile cap, ECDsa key, GpData.Lfdbh hash) =>
        GpCrypto.EcdsaSignToRs(key, cap.GetLoadFileDataHash(hash.ToHashAlgorithm()));
}
