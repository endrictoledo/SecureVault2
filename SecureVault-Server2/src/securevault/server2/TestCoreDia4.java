package securevault.server2;

import com.google.gson.Gson;
import java.security.KeyPair;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.SecretKey;
import securevault.server2.dao.ConexionBD;
import securevault.server2.dao.TokenRevocadoDAO;
import securevault.server2.dao.UsuarioDAO;
import securevault.server2.modelo.PayloadInterno;
import securevault.server2.modelo.RespuestaServidor;
import securevault.server2.modelo.TramaCliente;
import securevault.server2.red.Constantes;
import securevault.server2.red.EnrutadorCore;
import securevault.server2.seguridad.AlmacenDesafiosMFA;
import securevault.server2.seguridad.AlmacenLlavesCore;
import securevault.server2.seguridad.ControlIntentosLogin;
import securevault.server2.seguridad.CryptoAESUtil;
import securevault.server2.seguridad.CryptoRSAUtil;
import securevault.server2.seguridad.PoliticaRBAC;
import securevault.server2.seguridad.ServicioAutenticacionCore;
import securevault.server2.seguridad.TokenUtil;

/**
 * Pruebas unitarias de Día 4 para Core:
 * PoliticaRBAC, cifrado híbrido en EnrutadorCore, rechazo sin cifrado,
 * verificación de roles y revocación de token en BD.
 */
public final class TestCoreDia4 {

    private static final Gson GSON = new Gson();

    private TestCoreDia4() {
    }

    public static void main(String[] args) throws Exception {
        System.out.println("=== Pruebas de Core Auth, Tokens y RBAC (Día 4) ===");

        probarPoliticaRbac();
        probarEnrutadorHibridoYRevocacion();

        System.out.println("=== [EXITO] Todas las pruebas de Server2 Día 4 pasaron ===");
    }

    private static void probarPoliticaRbac() {
        if (!PoliticaRBAC.rolPermitido(Constantes.ACCION_CREAR_ORDEN, "OPERADOR")) {
            throw new AssertionError("OPERADOR debe poder CREAR_ORDEN.");
        }
        if (PoliticaRBAC.rolPermitido(Constantes.ACCION_AUTORIZAR_ORDEN, "OPERADOR")) {
            throw new AssertionError("OPERADOR NO debe poder AUTORIZAR_ORDEN.");
        }
        if (!PoliticaRBAC.rolPermitido(Constantes.ACCION_AUTORIZAR_ORDEN, "AUTORIZADOR")) {
            throw new AssertionError("AUTORIZADOR debe poder AUTORIZAR_ORDEN.");
        }
        if (PoliticaRBAC.rolPermitido(Constantes.ACCION_AUDITAR_BITACORA, "AUTORIZADOR")) {
            throw new AssertionError("AUTORIZADOR NO debe poder AUDITAR_BITACORA.");
        }
        if (!PoliticaRBAC.rolPermitido(Constantes.ACCION_AUDITAR_BITACORA, "AUDITOR")) {
            throw new AssertionError("AUDITOR debe poder AUDITAR_BITACORA.");
        }
        System.out.println("[OK] Matriz RBAC verificada para los 3 roles.");
    }

    private static void probarEnrutadorHibridoYRevocacion() throws Exception {
        KeyPair parCore = CryptoRSAUtil.generarParLlaves();
        AlmacenLlavesCore almacen = new AlmacenLlavesCore(parCore);

        try (ConexionBD conexionBD = new ConexionBD()) {
            UsuarioDAO usuarioDAO = new UsuarioDAO(conexionBD);
            TokenRevocadoDAO tokenDAO = new TokenRevocadoDAO(conexionBD);
            ServicioAutenticacionCore servicioAuth = new ServicioAutenticacionCore(
                    usuarioDAO, tokenDAO, new AlmacenDesafiosMFA(), new ControlIntentosLogin());
            EnrutadorCore enrutador = new EnrutadorCore(almacen, servicioAuth);

            // 1) GET_PUBLIC_KEY sin cifrado previo
            RespuestaServidor respPub = enrutador.procesarTramaCliente(
                    "{\"accion\":\"" + Constantes.ACCION_GET_PUBLIC_KEY + "\"}");
            if (!respPub.isExito() || !(respPub.getDatos() instanceof String)) {
                throw new AssertionError("GET_PUBLIC_KEY falló.");
            }
            String pubB64 = (String) respPub.getDatos();

            // 2) LOGIN sin cifrado híbrido -> RECHAZADO
            RespuestaServidor respSinCifrar = enrutador.procesarTramaCliente(
                    "{\"accion\":\"" + Constantes.ACCION_LOGIN + "\"}");
            if (respSinCifrar.isExito() || !"400_CIFRADO_REQUERIDO".equals(respSinCifrar.getCodigo())) {
                throw new AssertionError("Debió exigir cifrado híbrido fuera de GET_PUBLIC_KEY.");
            }

            // 3) Token de OPERADOR intentando AUDITAR_BITACORA -> 403_ACCESO_DENEGADO
            String tokenOperador = TokenUtil.generarToken(1, "operador1", "OPERADOR");
            String tramaAudit = cifrarTrama(
                    pubB64, Constantes.ACCION_AUDITAR_BITACORA, tokenOperador, new LinkedHashMap<String, String>());
            RespuestaServidor respRbac = enrutador.procesarTramaCliente(tramaAudit);
            if (respRbac.isExito() || !ServicioAutenticacionCore.CODIGO_PROHIBIDO.equals(respRbac.getCodigo())) {
                throw new AssertionError("Se esperaba 403_ACCESO_DENEGADO para OPERADOR en AUDITAR_BITACORA.");
            }

            // 4) LOGOUT revoca el token en MySQL y bloquea su reutilización posterior
            String tramaLogout = cifrarTrama(
                    pubB64, Constantes.ACCION_LOGOUT, tokenOperador, new LinkedHashMap<String, String>());
            RespuestaServidor respLogout = enrutador.procesarTramaCliente(tramaLogout);
            if (!respLogout.isExito()) {
                throw new AssertionError("LOGOUT válido debió tener éxito: " + respLogout.getMensaje());
            }

            String tramaPostLogout = cifrarTrama(
                    pubB64, Constantes.ACCION_CREAR_ORDEN, tokenOperador, new LinkedHashMap<String, String>());
            RespuestaServidor respRevocado = enrutador.procesarTramaCliente(tramaPostLogout);
            if (respRevocado.isExito()
                    || !ServicioAutenticacionCore.CODIGO_NO_AUTORIZADO.equals(respRevocado.getCodigo())) {
                throw new AssertionError("Token revocado en LOGOUT debió ser rechazado.");
            }

            System.out.println("[OK] EnrutadorCore híbrido, RBAC (403) y revocación en BD (LOGOUT) verificados.");
        }
    }

    private static String cifrarTrama(
            String llavePublicaB64,
            String accion,
            String token,
            Map<String, String> datos) throws Exception {
        SecretKey aes = CryptoAESUtil.generarClaveAES();
        byte[] iv = CryptoAESUtil.generarIV();
        PayloadInterno payload = new PayloadInterno(accion, token, datos, null);
        String payloadCifrado = CryptoAESUtil.cifrarAES(GSON.toJson(payload), aes, iv);
        byte[] aesCifrada = CryptoRSAUtil.cifrarRSA(
                aes.getEncoded(), CryptoRSAUtil.base64ALlavePublica(llavePublicaB64));
        TramaCliente trama = new TramaCliente(
                Base64.getEncoder().encodeToString(aesCifrada),
                Base64.getEncoder().encodeToString(iv),
                payloadCifrado);
        return GSON.toJson(trama);
    }
}
