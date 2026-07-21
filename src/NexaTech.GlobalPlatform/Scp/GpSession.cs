// Ported from pro.javacard.gp.GPSession — © 2015-present Martin Paljak, LGPL-3.0-or-later.
// Faithful to GlobalPlatformPro's inline command structure (not a separate Command-pattern layer).
// Delegated-management tokens, DAP and PUT KEY are added in stage 7; this covers the core
// SELECT / open secure channel / LOAD / INSTALL / DELETE / GET STATUS / STORE DATA flow.
using NexaTech.GlobalPlatform.CapFiles;
using NexaTech.GlobalPlatform.Data;

namespace NexaTech.GlobalPlatform.Scp;

public sealed class GpSession
{
    public const int SwNoError = 0x9000;

    private const byte ClaGp = 0x80;
    private const byte ClaMac = 0x84;
    private const byte InsSelect = 0xA4;
    private const byte InsInitializeUpdate = 0x50;
    private const byte InsExternalAuthenticate = 0x82;
    private const byte InsInstall = 0xE6;
    private const byte InsLoad = 0xE8;
    private const byte InsDelete = 0xE4;
    private const byte InsGetStatus = 0xF2;
    private const byte InsStoreData = 0xE2;
    private const byte InsGetData = 0xCA;
    private const byte InsPutKey = 0xD8;

    private const byte P1InstallForLoad = 0x02;
    private const byte P1InstallForMakeSelectable = 0x08;
    private const byte P1InstallForInstall = 0x04;
    private const byte P1InstallAndMakeSelectable = P1InstallForInstall | P1InstallForMakeSelectable;
    private const byte P1LastBlock = 0x80;

    private readonly ApduTransmit _transmit;
    private Aid _sdAid;

    public GpCardProfile Profile { get; set; } = GpCardProfile.Default;
    public int BlockSize { get; set; } = 255;

    /// <summary>Delegated-management token source for INSTALL/LOAD/DELETE (default: none — appends the zero token length).</summary>
    public DmTokenizer Tokenizer { get; set; } = DmTokenizer.None();

    /// <summary>Confirmation-receipt verifier (default: accept everything).</summary>
    public ReceiptVerifier Verifier { get; set; } = ReceiptVerifier.Null();
    public SecureChannelVersion Channel { get; private set; }
    public int ScpKeyVersion { get; private set; }

    private SecureChannelWrapper? _wrapper;
    private byte[] _sessionContext = [];
    private PlaintextKeys? _cardKeys;

    public GpSession(ApduTransmit transmit, Aid sdAid)
    {
        ArgumentNullException.ThrowIfNull(transmit);
        _transmit = transmit;
        _sdAid = sdAid;
    }

    public Aid Aid => _sdAid;

    // --- Raw (unwrapped) and secure (wrapped) transmit ---

    private byte[] SendRaw(ReadOnlySpan<byte> command)
    {
        var buffer = new byte[ApduTransport.MaxResponseLength + 16];
        var n = _transmit(command, buffer);
        return buffer[..n];
    }

    /// <summary>Wraps a command in the open secure channel, sends it, and unwraps the response.</summary>
    public byte[] Transmit(ReadOnlySpan<byte> command)
    {
        if (_wrapper is null)
        {
            throw new GpException("No secure channel is open.");
        }
        var wrapped = _wrapper.Wrap(command);
        var response = SendRaw(wrapped);
        return _wrapper.Unwrap(response);
    }

    private ResponseApdu TransmitChecked(ReadOnlySpan<byte> command, string operation, params ReadOnlySpan<int> accepted)
    {
        var response = ResponseApdu.Parse(Transmit(command));
        Check(response, operation, accepted);
        return response;
    }

    private static void Check(ResponseApdu response, string operation, ReadOnlySpan<int> accepted)
    {
        if (response.RawStatus == SwNoError || accepted.Contains(response.RawStatus))
        {
            return;
        }
        throw new GpStatusException(operation, response.RawStatus);
    }

    // --- SELECT ---

    public void Select(Aid aid)
    {
        _sdAid = aid;
        var command = ApduCodec.EncodeCommand(0x00, InsSelect, 0x04, 0x00, aid.Span, 256);
        var response = ResponseApdu.Parse(SendRaw(command));
        Check(response, "SELECT", [0x6283]); // 6283 = CARD_LOCKED, logged but tolerated
    }

    // --- INITIALIZE UPDATE + EXTERNAL AUTHENTICATE ---

    public void OpenSecureChannel(PlaintextKeys keys, SecureChannelVersion? scp, byte[]? hostChallenge, ApduMode securityLevel)
    {
        securityLevel = ApduModes.Normalize(securityLevel);
        var s16 = (scp is { Scp: ScpVersion.Scp03 } v && (v.I & 0x01) == 0x01) || hostChallenge?.Length == 16;
        hostChallenge ??= GpCrypto.Random(s16 ? 16 : 8);

        var initP2 = scp?.Scp == ScpVersion.Scp01 ? keys.KeyId : 0;
        var initUpdate = ApduCodec.EncodeCommand(ClaGp, InsInitializeUpdate, keys.Version, initP2, hostChallenge, 256);
        var response = ResponseApdu.Parse(SendRaw(initUpdate));
        Check(response, "INITIALIZE UPDATE", []);

        var r = response.Data.ToArray();
        if (r.Length < 28)
        {
            throw new GpDataException("INITIALIZE UPDATE response with too small length", r);
        }

        // key info byte 11 selects the SCP version; validate the total length accordingly.
        var expectedLen = r[11] switch
        {
            0x01 or 0x02 => 28,
            0x03 => 29 + ((r[12] & 0x10) == 0x10 ? 3 : 0) + ((r[12] & 0x01) == 0x01 ? 16 : 0),
            _ => throw new GpDataException("Unsupported SCP version", r),
        };
        if (expectedLen != r.Length)
        {
            throw new GpException($"Invalid INITIALIZE UPDATE response length: {r.Length}");
        }

        var diversificationData = r[..10];
        ScpKeyVersion = r[10];
        var scpv = r[11];
        var offset = 12;
        Channel = scpv == 0x03
            ? SecureChannelVersion.ValueOf(scpv, r[offset++])
            : SecureChannelVersion.ValueOf(scpv);

        var challengeLen = s16 ? 16 : 8;
        var cardChallenge = r[offset..(offset + challengeLen)];
        offset += challengeLen;
        var cardCryptogram = r[offset..(offset + challengeLen)];
        offset += challengeLen;

        byte[]? seq = Channel.Scp switch
        {
            ScpVersion.Scp02 => r[12..14],
            ScpVersion.Scp03 when (Channel.I & 0x10) == 0x10 => r[offset..(offset + 3)],
            _ => null,
        };

        _cardKeys = keys.Diversify(Channel.Scp, diversificationData);
        _sessionContext = Channel.Scp == ScpVersion.Scp02 ? seq! : GpUtils.Concatenate(hostChallenge, cardChallenge);

        var encKey = _cardKeys.GetSessionKey(KeyPurpose.Enc, _sessionContext)!;
        var macKey = _cardKeys.GetSessionKey(KeyPurpose.Mac, _sessionContext)!;
        var rmacKey = _cardKeys.GetSessionKey(KeyPurpose.Rmac, _sessionContext);

        var cntx = GpUtils.Concatenate(hostChallenge, cardChallenge);
        var expectedCardCryptogram = Channel.Scp is ScpVersion.Scp01 or ScpVersion.Scp02
            ? GpCrypto.Mac3Des(cntx, encKey, new byte[8])
            : GpCrypto.Scp03Kdf(macKey, 0x00, cntx, s16 ? 128 : 64);
        if (!cardCryptogram.AsSpan().SequenceEqual(expectedCardCryptogram))
        {
            throw new GpException(
                "Card cryptogram invalid! DO NOT re-try the same command/keys or you may brick the card.");
        }

        byte[] hostCryptogram;
        switch (Channel.Scp)
        {
            case ScpVersion.Scp01:
                hostCryptogram = GpCrypto.Mac3Des(GpUtils.Concatenate(cardChallenge, hostChallenge), encKey, new byte[8]);
                _wrapper = new Scp01Wrapper(encKey, macKey, BlockSize);
                break;
            case ScpVersion.Scp02:
                hostCryptogram = GpCrypto.Mac3Des(GpUtils.Concatenate(cardChallenge, hostChallenge), encKey, new byte[8]);
                _wrapper = new Scp02Wrapper(encKey, macKey, rmacKey, BlockSize);
                break;
            default:
                hostCryptogram = GpCrypto.Scp03Kdf(macKey, 0x01, cntx, s16 ? 128 : 64);
                _wrapper = new Scp03Wrapper(encKey, macKey, rmacKey, BlockSize, s16);
                break;
        }

        var p1 = ApduModes.ToP1(securityLevel);
        var extAuth = ApduCodec.EncodeCommand(ClaMac, InsExternalAuthenticate, p1, 0, hostCryptogram, 0);
        var extAuthResp = ResponseApdu.Parse(Transmit(extAuth));
        Check(extAuthResp, "EXTERNAL AUTHENTICATE", []);

        _wrapper.SetSecurityLevel(securityLevel);
    }

    // --- GET DATA ---

    public byte[]? GetData(int p1, int p2)
    {
        var response = ResponseApdu.Parse(Transmit(ApduCodec.EncodeCommand(ClaGp, InsGetData, p1, p2, [], 256)));
        return response.RawStatus == SwNoError ? response.Data.ToArray() : null;
    }

    // --- LOAD (INSTALL [for load] + LOAD blocks) ---

    public void LoadCapFile(CapFile cap, Aid? targetDomain, GpData.Lfdbh? hashFunction)
        => LoadCapFile(cap, targetDomain, null, null, hashFunction);

    public void LoadCapFile(CapFile cap, Aid? targetDomain, Aid? dapDomain, byte[]? dap, GpData.Lfdbh? hashFunction)
    {
        var domain = targetDomain ?? _sdAid;
        var hash = hashFunction is null ? [] : cap.GetLoadFileDataHash(hashFunction.Value.ToHashAlgorithm());
        var code = cap.GetCode();
        var pkg = cap.PackageAid;

        var installForLoad = Tokenizer.Tokenize(
            ApduCodec.EncodeCommand(ClaGp, InsInstall, P1InstallForLoad, 0x00, BuildInstallLoadData(pkg, domain, hash), 256));
        Verifier.Check(TransmitChecked(installForLoad, "INSTALL [for load]"), ReceiptVerifier.Load(pkg, domain));

        using var loadBlock = new MemoryStream();
        if (dap is not null && dapDomain is Aid dapAid)
        {
            var dapLen = GpUtils.EncodeLength(dap.Length);
            loadBlock.WriteByte(0xE2);
            loadBlock.Write(GpUtils.EncodeLength(1 + 1 + dapAid.Length + 1 + dapLen.Length + dap.Length));
            loadBlock.WriteByte(0x4F);
            loadBlock.WriteByte((byte)dapAid.Length);
            loadBlock.Write(dapAid.Span);
            loadBlock.WriteByte(0xC3);
            loadBlock.Write(dapLen);
            loadBlock.Write(dap);
        }
        loadBlock.WriteByte(0xC4); // Load File Data Block (GP 2.2.1 §11.6.2.3)
        loadBlock.Write(GpUtils.EncodeLength(code.Length));
        loadBlock.Write(code);

        var blocks = GpUtils.SplitArray(loadBlock.ToArray(), _wrapper!.GetBlockSize());
        for (var i = 0; i < blocks.Count; i++)
        {
            var p1 = i == blocks.Count - 1 ? P1LastBlock : (byte)0x00;
            TransmitChecked(ApduCodec.EncodeCommand(ClaGp, InsLoad, p1, (byte)i, blocks[i], 256), "LOAD");
        }
    }

    // --- INSTALL [for install and make selectable] ---

    public void InstallAndMakeSelectable(
        Aid packageAid, Aid appletAid, Aid? instanceAid, IEnumerable<Privilege> privileges, byte[]? installParams)
    {
        var instance = instanceAid ?? appletAid;
        var data = BuildInstallData(packageAid, appletAid, instance, privileges, installParams);
        var command = Tokenizer.Tokenize(ApduCodec.EncodeCommand(ClaGp, InsInstall, P1InstallAndMakeSelectable, 0x00, data, 0));
        Verifier.Check(
            TransmitChecked(command, "INSTALL [for install and make selectable]"),
            ReceiptVerifier.InstallMakeSelectable(packageAid, instance));
    }

    internal static byte[] BuildInstallData(
        Aid packageAid, Aid appletAid, Aid instanceAid, IEnumerable<Privilege> privileges, byte[]? installParams)
    {
        byte[] wrappedParams;
        if (installParams is null || installParams.Length == 0)
        {
            wrappedParams = [0xC9, 0x00];
        }
        else if (installParams[0] == 0xC9)
        {
            wrappedParams = installParams;
        }
        else
        {
            wrappedParams = [0xC9, .. GpUtils.EncodeLength(installParams.Length), .. installParams];
        }

        var privs = Privileges.Encode(privileges, 3);
        using var bo = new MemoryStream();
        WriteLv(bo, packageAid.Span);
        WriteLv(bo, appletAid.Span);
        WriteLv(bo, instanceAid.Span);
        WriteLv(bo, privs);
        bo.Write(GpUtils.EncodeLength(wrappedParams.Length));
        bo.Write(wrappedParams);
        return bo.ToArray();
    }

    // --- DELETE ---

    public void DeleteAid(Aid aid, bool deleteDependencies)
    {
        var command = Tokenizer.Tokenize(
            ApduCodec.EncodeCommand(ClaGp, InsDelete, 0x00, deleteDependencies ? 0x80 : 0x00, BuildDeleteData(aid), 0));
        // tolerate "not found" for idempotent delete
        Verifier.Check(TransmitChecked(command, "DELETE", 0x6A88, 0x6A82), ReceiptVerifier.Delete(aid));
    }

    // --- Command data builders (exposed internally for byte-exact tests) ---

    internal static byte[] BuildDeleteData(Aid aid) => [0x4F, (byte)aid.Length, .. aid.Span];

    internal static byte[] BuildInstallLoadData(Aid pkg, Aid domain, byte[] hash)
    {
        using var bo = new MemoryStream();
        WriteLv(bo, pkg.Span);
        WriteLv(bo, domain.Span);
        WriteLv(bo, hash);
        bo.Write(GpUtils.EncodeLength(0)); // empty load parameters
        return bo.ToArray();
    }

    // --- PUT KEY (rotate the symmetric key set) ---

    public byte[] PutKeys(PlaintextKeys newKeys, bool replace)
    {
        if (_cardKeys is null)
        {
            throw new GpException("No secure channel is open.");
        }
        var p1 = replace ? newKeys.Version : 0x00;
        var p2 = 0x01 | 0x80; // key id 1, "more than one key"

        using var bo = new MemoryStream();
        bo.WriteByte((byte)newKeys.Version);
        foreach (var p in (ReadOnlySpan<KeyPurpose>)[KeyPurpose.Enc, KeyPurpose.Mac, KeyPurpose.Dek])
        {
            bo.Write(EncodeKeyForPut(_cardKeys, newKeys, p));
        }
        var response = TransmitChecked(ApduCodec.EncodeCommand(ClaGp, InsPutKey, p1, p2, bo.ToArray(), 0), "PUT KEY");
        return response.Data.ToArray();
    }

    private byte[] EncodeKeyForPut(PlaintextKeys dek, PlaintextKeys other, KeyPurpose p)
    {
        var cgram = dek.EncryptKey(other, p, _sessionContext);
        var kcv = other.Kcv(p);
        using var bo = new MemoryStream();
        if (other.IsAes)
        {
            bo.WriteByte(0x88);                 // AES key type
            bo.WriteByte((byte)(cgram.Length + 1));
            bo.WriteByte((byte)other.KeyLength); // actual key length
        }
        else
        {
            bo.WriteByte(0x80);                 // 3DES key type
            bo.WriteByte((byte)cgram.Length);
        }
        bo.Write(cgram);
        bo.WriteByte((byte)kcv.Length);
        bo.Write(kcv);
        return bo.ToArray();
    }

    // --- STORE DATA ---

    public List<byte[]> StoreData(byte[] data, int p1)
    {
        var blocks = GpUtils.SplitArray(data, _wrapper!.GetBlockSize());
        var responses = new List<byte[]>();
        for (var i = 0; i < blocks.Count; i++)
        {
            var v = i == blocks.Count - 1 ? p1 | P1LastBlock : p1 & ~P1LastBlock;
            var response = TransmitChecked(
                ApduCodec.EncodeCommand(ClaGp, InsStoreData, v, 0, blocks[i], 0), "STORE DATA");
            responses.Add(response.Data.ToArray());
        }
        return responses;
    }

    // --- GET STATUS / registry ---

    public GpRegistry GetStatus()
    {
        var registry = new GpRegistry();
        registry.ParseAndPopulate(0x80, GetConcatenatedStatus(0x80), GpKind.Isd, Profile);
        registry.ParseAndPopulate(0x40, GetConcatenatedStatus(0x40), GpKind.App, Profile);
        if (Profile.ReportsModules)
        {
            registry.ParseAndPopulate(0x10, GetConcatenatedStatus(0x10), GpKind.Pkg, Profile);
        }
        registry.ParseAndPopulate(0x20, GetConcatenatedStatus(0x20), GpKind.Pkg, Profile);
        return registry;
    }

    private byte[] GetConcatenatedStatus(int p1)
    {
        var p2 = Profile.StatusUsesTags ? 0x02 : 0x00;
        byte[] query = [0x4F, 0x00];
        var response = ResponseApdu.Parse(Transmit(ApduCodec.EncodeCommand(ClaGp, InsGetStatus, p1, p2, query, 256)));

        var sw = response.RawStatus;
        if (sw != SwNoError && sw != 0x6310)
        {
            return response.Data.ToArray(); // 6A88/6A86/6A81 => nothing to report
        }

        using var bo = new MemoryStream();
        bo.Write(response.Data);
        while (response.RawStatus == 0x6310 && response.Data.Length > 0)
        {
            response = ResponseApdu.Parse(
                Transmit(ApduCodec.EncodeCommand(ClaGp, InsGetStatus, p1, p2 | 0x01, query, 256)));
            Check(response, "GET STATUS", [0x6310]);
            bo.Write(response.Data);
        }
        return bo.ToArray();
    }

    private static void WriteLv(Stream stream, ReadOnlySpan<byte> value)
    {
        stream.WriteByte((byte)value.Length);
        stream.Write(value);
    }
}
