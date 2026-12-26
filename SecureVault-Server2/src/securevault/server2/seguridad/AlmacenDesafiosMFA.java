package securevault.server2.seguridad;

import java.security.GeneralSecurityException;
import java.util.Iterator;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import securevault.server2.modelo.Usuario;

/**
 * Almacén en memoria de desafíos MFA emitidos tras validar usuario y contraseña.
 * Cada desafío expira por TTL, limita intentos fallidos y se consume una sola vez.
 */
public final class AlmacenDesafiosMFA {

    public static final long TTL_DEFAULT_MS = 120_000L;
    public static final int MAX_INTENTOS_MFA = 3;
    private static final int UMBRAL_LIMPIEZA = 1024;

    private final long ttlMs;
    private final int maxIntentos;
    private final ConcurrentHashMap<String, DesafioMFA> desafios = new ConcurrentHashMap<>();

    public AlmacenDesafiosMFA() {
        this(TTL_DEFAULT_MS, MAX_INTENTOS_MFA);
    }

    public AlmacenDesafiosMFA(long ttlMs, int maxIntentos) {
        if (ttlMs < 5_000L || maxIntentos < 1) {
            throw new IllegalArgumentException("Configuración MFA inválida.");
        }
        this.ttlMs = ttlMs;
        this.maxIntentos = maxIntentos;
    }

    public DesafioEmitido emitirDesafio(Usuario usuario) {
        long ahora = System.currentTimeMillis();
        if (desafios.size() > UMBRAL_LIMPIEZA) {
            limpiarExpirados(ahora);
        }
        String challengeId = UUID.randomUUID().toString();
        DesafioMFA entrada = new DesafioMFA(
                usuario.getIdUsuario(),
                usuario.getUsername().getValor(),
                usuario.getRol(),
                usuario.getPinMfaHash(),
                usuario.getPinMfaSalt(),
                ahora + ttlMs,
                maxIntentos);
        desafios.put(challengeId, entrada);
        return new DesafioEmitido(challengeId, ttlMs / 1000L);
    }

    public ResultadoMfa verificarYConsumir(String challengeId, char[] pinMfaChars)
            throws GeneralSecurityException {
        if (challengeId == null || challengeId.trim().isEmpty()
                || pinMfaChars == null || pinMfaChars.length == 0) {
            return ResultadoMfa.rechazado();
        }

        String clave = challengeId.trim();
        DesafioMFA entrada = desafios.get(clave);
        if (entrada == null) {
            return ResultadoMfa.rechazado();
        }

        synchronized (entrada) {
            if (entrada.consumido || System.currentTimeMillis() > entrada.expiraEnMs) {
                desafios.remove(clave, entrada);
                return ResultadoMfa.rechazado(entrada.username);
            }

            boolean coincide = HashUtil.verificarPBKDF2(
                    pinMfaChars, entrada.pinMfaHash, entrada.pinMfaSalt);
            if (coincide) {
                entrada.consumido = true;
                desafios.remove(clave, entrada);
                return ResultadoMfa.aceptado(entrada.idUsuario, entrada.username, entrada.rol);
            }

            entrada.intentosRestantes--;
            if (entrada.intentosRestantes <= 0) {
                entrada.consumido = true;
                desafios.remove(clave, entrada);
            }
            return ResultadoMfa.rechazado(entrada.username);
        }
    }

    private void limpiarExpirados(long ahora) {
        Iterator<Map.Entry<String, DesafioMFA>> it = desafios.entrySet().iterator();
        while (it.hasNext()) {
            if (it.next().getValue().expiraEnMs < ahora) {
                it.remove();
            }
        }
    }

    public static final class DesafioEmitido {

        private final String challengeId;
        private final long expiraEnSeg;

        public DesafioEmitido(String challengeId, long expiraEnSeg) {
            this.challengeId = challengeId;
            this.expiraEnSeg = expiraEnSeg;
        }

        public String getChallengeId() {
            return challengeId;
        }

        public long getExpiraEnSeg() {
            return expiraEnSeg;
        }
    }

    public static final class ResultadoMfa {

        private final boolean valido;
        private final int idUsuario;
        private final String username;
        private final String rol;

        private ResultadoMfa(boolean valido, int idUsuario, String username, String rol) {
            this.valido = valido;
            this.idUsuario = idUsuario;
            this.username = username;
            this.rol = rol;
        }

        public static ResultadoMfa rechazado() {
            return new ResultadoMfa(false, 0, null, null);
        }

        public static ResultadoMfa rechazado(String username) {
            return new ResultadoMfa(false, 0, username, null);
        }

        public static ResultadoMfa aceptado(int idUsuario, String username, String rol) {
            return new ResultadoMfa(true, idUsuario, username, rol);
        }

        public boolean isValido() {
            return valido;
        }

        public int getIdUsuario() {
            return idUsuario;
        }

        public String getUsername() {
            return username;
        }

        public String getRol() {
            return rol;
        }
    }

    private static final class DesafioMFA {

        private final int idUsuario;
        private final String username;
        private final String rol;
        private final String pinMfaHash;
        private final String pinMfaSalt;
        private final long expiraEnMs;
        private int intentosRestantes;
        private boolean consumido;

        DesafioMFA(
                int idUsuario,
                String username,
                String rol,
                String pinMfaHash,
                String pinMfaSalt,
                long expiraEnMs,
                int intentosRestantes) {
            this.idUsuario = idUsuario;
            this.username = username;
            this.rol = rol;
            this.pinMfaHash = pinMfaHash;
            this.pinMfaSalt = pinMfaSalt;
            this.expiraEnMs = expiraEnMs;
            this.intentosRestantes = intentosRestantes;
            this.consumido = false;
        }
    }
}
