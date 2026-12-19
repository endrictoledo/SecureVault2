package securevault.cliente2;

import java.util.Collections;
import securevault.cliente2.modelo.RespuestaServidor;
import securevault.cliente2.red.ClienteTransporteHibrido;
import securevault.cliente2.red.Constantes;
import securevault.cliente2.seguridad.BufferPinSeguro;
import securevault.cliente2.seguridad.SecretoSeguro;
import securevault.cliente2.seguridad.ServicioAuthCliente;
import securevault.cliente2.seguridad.SesionCliente;

/**
 * Pruebas unitarias del Cliente (Día 4) y prueba opcional end-to-end contra Proxy/Core activos.
 */
public final class TestClienteDia4 {

    private TestClienteDia4() {
    }

    public static void main(String[] args) throws Exception {
        System.out.println("=== Pruebas de Cliente Día 4 ===");
        probarBufferPinSeguro();

        String usuario = System.getProperty("sv.test.user");
        String password = System.getProperty("sv.test.pass");
        String pin = System.getProperty("sv.test.pin");
        if (usuario != null && password != null && pin != null) {
            probarFlujoCompletoEndToEnd(usuario, password.toCharArray(), pin.toCharArray());
        } else {
            System.out.println("[INFO] Prueba E2E en vivo omitida (sin propiedades -Dsv.test.*).");
        }
        System.out.println("=== [EXITO] Pruebas de Cliente Día 4 completadas ===");
    }

    private static void probarBufferPinSeguro() {
        BufferPinSeguro buffer = new BufferPinSeguro(6, 8);
        char[] digitos = {'1', '2', '3', '4', '5', '6'};
        for (char d : digitos) {
            if (!buffer.agregarDigito(d)) {
                throw new AssertionError("No se pudo agregar dígito válido.");
            }
        }
        if (!buffer.estaListo() || buffer.getLongitud() != 6) {
            throw new AssertionError("BufferPinSeguro debió reportar 6 dígitos listos.");
        }
        SecretoSeguro secreto = buffer.consumirComoSecretoSeguro();
        if (buffer.getLongitud() != 0 || buffer.estaListo()) {
            throw new AssertionError("El buffer interno debió limpiarse tras consumir.");
        }
        char[] leido = secreto.consumirChars();
        if (!"123456".equals(new String(leido))) {
            throw new AssertionError("PIN recuperado incorrecto.");
        }
        SecretoSeguro.limpiarArreglo(leido);
        System.out.println("[OK] BufferPinSeguro y SecretoSeguro verificados.");
    }

    private static void probarFlujoCompletoEndToEnd(
            String usuario, char[] passChars, char[] pinChars) throws Exception {
        ClienteTransporteHibrido transporte = new ClienteTransporteHibrido();
        ServicioAuthCliente auth = new ServicioAuthCliente(transporte);

        // 1) Contraseña incorrecta -> debe fallar
        try (SecretoSeguro passMala = new SecretoSeguro("ClaveIncorrecta999".toCharArray())) {
            try {
                auth.login(usuario, passMala);
                throw new AssertionError("Debió rechazar contraseña incorrecta.");
            } catch (ServicioAuthCliente.ExcepcionAuthCliente esperado) {
                System.out.println("[OK] Login con contraseña incorrecta rechazado: " + esperado.getCodigo());
            }
        }

        // 2) Login válido -> emite challengeId
        ServicioAuthCliente.ResultadoDesafioMfa desafio;
        try (SecretoSeguro passOk = new SecretoSeguro(passChars)) {
            SecretoSeguro.limpiarArreglo(passChars);
            desafio = auth.login(usuario, passOk);
        }
        if (desafio.getChallengeId() == null || desafio.getChallengeId().isEmpty()) {
            throw new AssertionError("No se recibió challengeId.");
        }
        System.out.println("[OK] Login paso 1 exitoso (challengeId recibido).");

        // 3) PIN MFA incorrecto -> debe fallar
        try (SecretoSeguro pinMalo = new SecretoSeguro("000000".toCharArray())) {
            try {
                auth.verificarMfa(desafio.getChallengeId(), pinMalo);
                throw new AssertionError("Debió rechazar PIN MFA incorrecto.");
            } catch (ServicioAuthCliente.ExcepcionAuthCliente esperado) {
                System.out.println("[OK] PIN MFA incorrecto rechazado: " + esperado.getCodigo());
            }
        }

        // 4) PIN MFA correcto -> emite Token y SesionCliente
        SesionCliente sesion;
        try (SecretoSeguro pinOk = new SecretoSeguro(pinChars)) {
            SecretoSeguro.limpiarArreglo(pinChars);
            sesion = auth.verificarMfa(desafio.getChallengeId(), pinOk);
        }
        System.out.println("[OK] MFA verificado (usuario=" + sesion.getUsername()
                + ", rol=" + sesion.getRol() + ").");

        char[] tokenCopia = sesion.copiarTokenChars();
        try {
            // 5) Verificar rechazo RBAC si OPERADOR intenta AUDITAR_BITACORA
            RespuestaServidor respRbac = transporte.enviarCifrado(
                    Constantes.ACCION_AUDITAR_BITACORA,
                    tokenCopia,
                    Collections.<String, String>emptyMap(),
                    null);
            if (respRbac.isExito() || !"403_ACCESO_DENEGADO".equals(respRbac.getCodigo())) {
                throw new AssertionError("Se esperaba 403_ACCESO_DENEGADO, recibido: " + respRbac.getCodigo());
            }
            System.out.println("[OK] RBAC en Core bloqueó AUDITAR_BITACORA para OPERADOR (403_ACCESO_DENEGADO).");

            // 6) Logout revoca token y bloquea reuso
            RespuestaServidor respLogout = auth.logout(sesion);
            if (!respLogout.isExito()) {
                throw new AssertionError("Logout falló: " + respLogout.getMensaje());
            }
            RespuestaServidor respReuso = transporte.enviarCifrado(
                    Constantes.ACCION_CREAR_ORDEN,
                    tokenCopia,
                    Collections.<String, String>emptyMap(),
                    null);
            if (respReuso.isExito() || !"401_NO_AUTORIZADO".equals(respReuso.getCodigo())) {
                throw new AssertionError("Token revocado debió rechazarse tras logout.");
            }
            System.out.println("[OK] Logout revocó token en MySQL y su reuso fue rechazado (401_NO_AUTORIZADO).");
        } finally {
            SecretoSeguro.limpiarArreglo(tokenCopia);
            sesion.cerrar();
        }
    }
}
