package securevault.cliente2.seguridad;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import securevault.cliente2.modelo.RespuestaServidor;
import securevault.cliente2.red.ClienteTransporteHibrido;
import securevault.cliente2.red.Constantes;

/**
 * Coordina los flujos de autenticación del Día 4 (LOGIN, VERIFY_MFA y LOGOUT)
 * usando {@link SecretoSeguro} y {@link ClienteTransporteHibrido}.
 */
public final class ServicioAuthCliente {

    private final ClienteTransporteHibrido transporte;

    public ServicioAuthCliente(ClienteTransporteHibrido transporte) {
        this.transporte = transporte;
    }

    public ResultadoDesafioMfa login(String username, SecretoSeguro passwordSecreto)
            throws IOException, GeneralSecurityException, ExcepcionAuthCliente {
        char[] passChars = passwordSecreto.consumirChars();
        Map<String, String> datos = new LinkedHashMap<>();
        try {
            datos.put("username", username == null ? "" : username.trim());
            datos.put("password", new String(passChars));

            RespuestaServidor resp = transporte.enviarCifrado(
                    Constantes.ACCION_LOGIN, null, datos, null);
            if (!resp.isExito() || !(resp.getDatos() instanceof Map)) {
                throw new ExcepcionAuthCliente(resp.getCodigo(), resp.getMensaje());
            }
            Map<?, ?> mapa = (Map<?, ?>) resp.getDatos();
            String challengeId = String.valueOf(mapa.get("challengeId"));
            long expiraEnSeg = extraerLong(mapa.get("expiraEnSeg"), 120L);
            return new ResultadoDesafioMfa(challengeId, expiraEnSeg);
        } finally {
            SecretoSeguro.limpiarArreglo(passChars);
            datos.clear();
        }
    }

    public SesionCliente verificarMfa(String challengeId, SecretoSeguro pinSecreto)
            throws IOException, GeneralSecurityException, ExcepcionAuthCliente {
        char[] pinChars = pinSecreto.consumirChars();
        Map<String, String> datos = new LinkedHashMap<>();
        try {
            datos.put("challengeId", challengeId == null ? "" : challengeId.trim());
            datos.put("pinMfa", new String(pinChars));

            RespuestaServidor resp = transporte.enviarCifrado(
                    Constantes.ACCION_VERIFY_MFA, null, datos, null);
            if (!resp.isExito() || !(resp.getDatos() instanceof Map)) {
                throw new ExcepcionAuthCliente(resp.getCodigo(), resp.getMensaje());
            }
            Map<?, ?> mapa = (Map<?, ?>) resp.getDatos();
            String rawToken = String.valueOf(mapa.get("token"));
            char[] tokenChars = rawToken.toCharArray();
            try {
                int idUsuario = (int) extraerLong(mapa.get("idUsuario"), 0L);
                String username = String.valueOf(mapa.get("username"));
                String rol = String.valueOf(mapa.get("rol"));
                long expiraEnMs = extraerLong(mapa.get("expiraEnMs"), 0L);
                return new SesionCliente(tokenChars, idUsuario, username, rol, expiraEnMs);
            } finally {
                Arrays.fill(tokenChars, '\0');
            }
        } finally {
            SecretoSeguro.limpiarArreglo(pinChars);
            datos.clear();
        }
    }

    public RespuestaServidor logout(SesionCliente sesion) throws IOException, GeneralSecurityException {
        if (sesion == null || !sesion.isActiva()) {
            return null;
        }
        char[] tokenChars = sesion.copiarTokenChars();
        try {
            return transporte.enviarCifrado(
                    Constantes.ACCION_LOGOUT,
                    tokenChars,
                    Collections.<String, String>emptyMap(),
                    null);
        } finally {
            Arrays.fill(tokenChars, '\0');
            sesion.cerrar();
        }
    }

    private static long extraerLong(Object valor, long defecto) {
        if (valor instanceof Number) {
            return ((Number) valor).longValue();
        }
        if (valor instanceof String) {
            try {
                return Long.parseLong((String) valor);
            } catch (NumberFormatException ignored) {
            }
        }
        return defecto;
    }

    public static final class ResultadoDesafioMfa {

        private final String challengeId;
        private final long expiraEnSeg;

        public ResultadoDesafioMfa(String challengeId, long expiraEnSeg) {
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

    public static final class ExcepcionAuthCliente extends Exception {

        private final String codigo;

        public ExcepcionAuthCliente(String codigo, String mensaje) {
            super(mensaje);
            this.codigo = codigo;
        }

        public String getCodigo() {
            return codigo;
        }
    }
}
