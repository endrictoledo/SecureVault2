package securevault.server2.seguridad;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import javax.crypto.SecretKey;

/**
 * Administra el par de llaves RSA-2048 del Servidor Central (Core) para el cifrado híbrido.
 */
public final class AlmacenLlavesCore {

    private static final String[] RUTAS_CANDIDATAS = {
        "llaves_locales",
        "../llaves_locales",
        "SecureVault-Server2/llaves_locales"
    };

    private final PrivateKey llavePrivada;
    private final PublicKey llavePublica;
    private final String llavePublicaBase64;

    public AlmacenLlavesCore(KeyPair parCore) {
        if (parCore == null || parCore.getPrivate() == null || parCore.getPublic() == null) {
            throw new IllegalArgumentException("El par de llaves del Core no puede ser nulo.");
        }
        this.llavePrivada = parCore.getPrivate();
        this.llavePublica = parCore.getPublic();
        this.llavePublicaBase64 = CryptoRSAUtil.llavePublicaABase64(llavePublica);
    }

    public static AlmacenLlavesCore cargarDesdeDisco() throws IOException, GeneralSecurityException {
        Path directorio = resolverDirectorioLlaves();
        String privB64 = new String(
                Files.readAllBytes(directorio.resolve("core_privada.key")), StandardCharsets.UTF_8).trim();
        String pubB64 = new String(
                Files.readAllBytes(directorio.resolve("core_publica.key")), StandardCharsets.UTF_8).trim();

        PrivateKey privada = CryptoRSAUtil.base64ALlavePrivada(privB64);
        PublicKey publica = CryptoRSAUtil.base64ALlavePublica(pubB64);
        return new AlmacenLlavesCore(new KeyPair(publica, privada));
    }

    private static Path resolverDirectorioLlaves() throws IOException {
        for (String candidata : RUTAS_CANDIDATAS) {
            Path p = Paths.get(candidata);
            if (Files.isRegularFile(p.resolve("core_privada.key"))
                    && Files.isRegularFile(p.resolve("core_publica.key"))) {
                return p;
            }
        }
        throw new IOException(
                "No se encontraron las llaves del Core en 'llaves_locales/'. Ejecuta GeneradorLlavesSetup.");
    }

    public String getLlavePublicaBase64() {
        return llavePublicaBase64;
    }

    public PublicKey getLlavePublica() {
        return llavePublica;
    }

    public SecretKey descifrarClaveAes(byte[] claveAesCifradaRsa) throws GeneralSecurityException {
        byte[] claveAesBytes = CryptoRSAUtil.descifrarRSA(claveAesCifradaRsa, llavePrivada);
        try {
            return CryptoAESUtil.reconstruirClaveAES(claveAesBytes);
        } finally {
            Arrays.fill(claveAesBytes, (byte) 0);
        }
    }
}
