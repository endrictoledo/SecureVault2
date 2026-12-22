package securevault.server2.seguridad;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import securevault.server2.dao.TokenRevocadoDAO;
import securevault.server2.dao.UsuarioDAO;
import securevault.server2.dominio.NombreUsuario;
import securevault.server2.dominio.PinMfa;
import securevault.server2.dominio.ValidacionDominioException;
import securevault.server2.modelo.Usuario;
import securevault.server2.dao.BitacoraDAO;

/**
 * Servicio central de autenticación (Login + MFA PIN), emisión/revocación de
 * tokens y RBAC. Integrado directamente con los DAOs y Primitivas de Dominio
 * del Día 3.
 */
public final class ServicioAutenticacionCore {

    public static final String CODIGO_NO_AUTORIZADO = "401_NO_AUTORIZADO";
    public static final String CODIGO_PROHIBIDO = "403_ACCESO_DENEGADO";

    private static final String ERR_CREDENCIALES = "Credenciales inválidas o cuenta no disponible.";
    private static final String ERR_MFA = "PIN MFA inválido o desafío expirado.";
    private static final String ERR_TOKEN = "Token inválido, expirado o revocado.";
    private static final String ERR_RBAC = "Acceso denegado para el rol actual.";

    private final UsuarioDAO usuarioDAO;
    private final TokenRevocadoDAO tokenRevocadoDAO;
    private final AlmacenDesafiosMFA almacenMfa;
    private final ControlIntentosLogin controlIntentos;
    private final BitacoraDAO bitacoraDAO;

    public ServicioAutenticacionCore(UsuarioDAO usuarioDAO, TokenRevocadoDAO tokenRevocadoDAO, AlmacenDesafiosMFA almacenMfa, ControlIntentosLogin controlIntentos) {
        this(usuarioDAO, tokenRevocadoDAO, almacenMfa, controlIntentos, null);
    }

    public ServicioAutenticacionCore(UsuarioDAO usuarioDAO, TokenRevocadoDAO tokenRevocadoDAO, AlmacenDesafiosMFA almacenMfa, ControlIntentosLogin controlIntentos, BitacoraDAO bitacoraDAO) {
        this.usuarioDAO = usuarioDAO;
        this.tokenRevocadoDAO = tokenRevocadoDAO;
        this.almacenMfa = almacenMfa;
        this.controlIntentos = controlIntentos;
        this.bitacoraDAO = bitacoraDAO;
    }

    public Map<String, Object> login(String rawUsername, char[] passwordChars)
            throws SQLException, GeneralSecurityException, ExcepcionAutenticacion {
        try {
            if (passwordChars == null || passwordChars.length == 0) {
                throw new ExcepcionAutenticacion(CODIGO_NO_AUTORIZADO, ERR_CREDENCIALES);
            }
            NombreUsuario username;
            try {
                username = NombreUsuario.of(rawUsername);
            } catch (ValidacionDominioException ex) {
                throw new ExcepcionAutenticacion(CODIGO_NO_AUTORIZADO, ERR_CREDENCIALES);
            }

            Usuario usuario = usuarioDAO.buscarPorUsername(username);
            if (usuario == null || !usuario.isActivo()
                    || controlIntentos.estaBloqueado(usuario.getIdUsuario())) {
                registrarBitacora(username.getValor(), "LOGIN_FALLIDO", "Usuario inexistente, inactivo o bloqueado");
                throw new ExcepcionAutenticacion(CODIGO_NO_AUTORIZADO, ERR_CREDENCIALES);
            }

            boolean passwordValido = HashUtil.verificarPBKDF2(
                    passwordChars, usuario.getPasswordHash(), usuario.getPasswordSalt());
            if (!passwordValido) {
                registrarBitacora(username.getValor(), "LOGIN_FALLIDO", "Contraseña incorrecta");
                controlIntentos.registrarFallo(usuario.getIdUsuario());
                throw new ExcepcionAutenticacion(CODIGO_NO_AUTORIZADO, ERR_CREDENCIALES);
            }

            AlmacenDesafiosMFA.DesafioEmitido desafio = almacenMfa.emitirDesafio(usuario);
            Map<String, Object> datos = new LinkedHashMap<>();
            datos.put("challengeId", desafio.getChallengeId());
            datos.put("expiraEnSeg", desafio.getExpiraEnSeg());
            registrarBitacora(username.getValor(), "LOGIN_EXITOSO", "Primer factor validado; desafío MFA emitido");
            return datos;
        } finally {
            if (passwordChars != null) {
                Arrays.fill(passwordChars, '\0');
            }
        }
    }

    public Map<String, Object> verificarMfa(String challengeId, char[] pinMfaChars)
            throws GeneralSecurityException, ExcepcionAutenticacion {
        char[] pinValidadoChars = null;
        try {
            if (pinMfaChars == null || pinMfaChars.length == 0) {
                throw new ExcepcionAutenticacion(CODIGO_NO_AUTORIZADO, ERR_MFA);
            }
            try {
                PinMfa pin = PinMfa.of(new String(pinMfaChars));
                pinValidadoChars = pin.aChars();
            } catch (ValidacionDominioException ex) {
                throw new ExcepcionAutenticacion(CODIGO_NO_AUTORIZADO, ERR_MFA);
            }

            AlmacenDesafiosMFA.ResultadoMfa resultado
                    = almacenMfa.verificarYConsumir(challengeId, pinValidadoChars);
            if (!resultado.isValido()) {
                registrarBitacora("DESCONOCIDO", "VERIFY_MFA_FALLIDO", "PIN MFA inválido o desafío expirado");
                throw new ExcepcionAutenticacion(CODIGO_NO_AUTORIZADO, ERR_MFA);
            }

            controlIntentos.reiniciar(resultado.getIdUsuario());
            String token = TokenUtil.generarToken(
                    resultado.getIdUsuario(), resultado.getUsername(), resultado.getRol());
            DatosToken datosToken = TokenUtil.extraerDatosSiEsValido(token);

            Map<String, Object> datos = new LinkedHashMap<>();
            datos.put("token", token);
            datos.put("idUsuario", resultado.getIdUsuario());
            datos.put("username", resultado.getUsername());
            datos.put("rol", resultado.getRol());
            datos.put("expiraEnMs", datosToken != null ? datosToken.getExp() : 0L);
            registrarBitacora(resultado.getUsername(), "VERIFY_MFA_EXITOSO", "MFA aprobado y token emitido para rol " + resultado.getRol());
            return datos;
        } finally {
            if (pinMfaChars != null) {
                Arrays.fill(pinMfaChars, '\0');
            }
            if (pinValidadoChars != null) {
                Arrays.fill(pinValidadoChars, '\0');
            }
        }
    }

    public DatosToken autenticarYAutorizar(String accion, String token)
            throws SQLException, ExcepcionAutenticacion {
        DatosToken datos = TokenUtil.extraerDatosSiEsValido(token);
        if (datos == null) {
            registrarBitacora(datos != null ? datos.getUsername() : "DESCONOCIDO", "TOKEN_INVALIDO", "Token alterado, expirado o revocado al intentar " + accion);
            throw new ExcepcionAutenticacion(CODIGO_NO_AUTORIZADO, ERR_TOKEN);
        }

        if (tokenRevocadoDAO.estaRevocado(datos.getJti())) {
            registrarBitacora(datos != null ? datos.getUsername() : "DESCONOCIDO", "TOKEN_INVALIDO", "Token alterado, expirado o revocado al intentar " + accion);
            throw new ExcepcionAutenticacion(CODIGO_NO_AUTORIZADO, ERR_TOKEN);
        }

        if (!PoliticaRBAC.rolPermitido(accion, datos.getRol())) {
            registrarBitacora(datos.getUsername(), "RBAC_DENEGADO", "Rol " + datos.getRol() + " sin permiso para " + accion);
            throw new ExcepcionAutenticacion(CODIGO_PROHIBIDO, ERR_RBAC);
        }
        return datos;
    }

    public void logout(DatosToken datos) throws SQLException {
        tokenRevocadoDAO.revocarToken(
                datos.getJti(),
                datos.getIdUsuario(),
                "LOGOUT",
                datos.getExp());
        registrarBitacora(datos.getUsername(), "LOGOUT", "Sesión cerrada y token revocado (jti=" + datos.getJti() + ")");
    }

    public static final class ExcepcionAutenticacion extends Exception {

        private final String codigo;

        public ExcepcionAutenticacion(String codigo, String mensaje) {
            super(mensaje);
            this.codigo = codigo;
        }

        public String getCodigo() {
            return codigo;
        }
    }

    private void registrarBitacora(String usuario, String accion, String detalle) {
        if (bitacoraDAO != null) {
            bitacoraDAO.registrarEvento(usuario, accion, detalle);
        }
    }
}
