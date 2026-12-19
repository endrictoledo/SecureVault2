package securevault.proxy2;

import com.google.gson.Gson;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import securevault.proxy2.modelo.SobreM2M;

/**
 * Prueba integral del entregable del Día 3:
 * "Canal M2M Proxy <-> Servidor funcionando y rechazando tráfico sin HMAC o abusivo."
 * REQUISITO: Tener encendidos primero CoreServer (9090) y ProxyServer (8443).
 */
public final class TestCanalM2M {

    private static final Gson GSON = new Gson();

    public static void main(String[] args) throws Exception {
        System.out.println("=== PRUEBA INTEGRAL DEL DIA 3 (CANAL M2M + FIREWALL) ===\n");

        // PRUEBA 1: Atacante intenta saltarse el Proxy y hablar directo al Core (9090) SIN HMAC
        String respSinHmac = enviarLinea(Constantes.PUERTO_SERVER, "{\"accion\":\"GET_PUBLIC_KEY\"}");
        System.out.println("1) Ataque directo al Core SIN HMAC -> " + respSinHmac);
        verificar(respSinHmac.contains("401_HMAC_INVALIDO"), "El Core debió rechazar tráfico sin HMAC.");

        // PRUEBA 2: Atacante arma un SobreM2M falso con firma inventada directo al Core (9090)
        String msgB64 = Base64.getEncoder().encodeToString("{\"accion\":\"GET_PUBLIC_KEY\"}".getBytes(StandardCharsets.UTF_8));
        SobreM2M sobreFalso = new SobreM2M(
                System.getenv(Constantes.ENV_ACCESS_KEY_ID),
                System.currentTimeMillis(),
                msgB64,
                "ZmlybWFGQUxTQV9pbnZlbnRhZGE="); // firma falsa en Base64
        String respHmacFalso = enviarLinea(Constantes.PUERTO_SERVER, GSON.toJson(sobreFalso));
        System.out.println("2) Ataque directo al Core con HMAC FALSO -> " + respHmacFalso);
        verificar(respHmacFalso.contains("401_HMAC_INVALIDO"), "El Core debió rechazar firma HMAC falsa.");

        // PRUEBA 3: Tráfico LEGÍTIMO pasando por el Proxy (8443) -> Proxy firma -> Core responde 200_OK
        String respLegitima = enviarLinea(Constantes.PUERTO_PROXY, "{\"accion\":\"GET_PUBLIC_KEY\"}");
        System.out.println("3) Flujo legítimo Cliente -> Proxy (8443) -> Core (9090) -> "
                + respLegitima.substring(0, Math.min(110, respLegitima.length())) + "...");
        verificar(respLegitima.contains("200_OK"), "El flujo legítimo por Proxy debió devolver 200_OK.");

        // PRUEBA 4: Inundación de peticiones al Proxy (Rate Limiting -> 429_RATE_LIMIT)
        boolean fueBloqueado = false;
        for (int i = 1; i <= 25; i++) {
            String r = enviarLinea(Constantes.PUERTO_PROXY, "{\"prueba\":" + i + "}");
            if (r.contains("429_RATE_LIMIT")) {
                System.out.println("4) Rate Limiting activado en petición #" + i + " -> " + r);
                fueBloqueado = true;
                break;
            }
        }
        verificar(fueBloqueado, "El Proxy debió bloquear la inundación con 429_RATE_LIMIT.");

        System.out.println("\n================================================================");
        System.out.println("[EXITO TOTAL] Entregable del Dia 3 verificado al 100%");
        System.out.println("================================================================");
    }

    private static String enviarLinea(int puerto, String mensajeJson) throws Exception {
        try (Socket socket = new Socket(Constantes.HOST_LOCAL, puerto);
             PrintWriter salida = new PrintWriter(
                     new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true);
             BufferedReader entrada = new BufferedReader(
                     new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8))) {
            salida.println(mensajeJson);
            salida.flush();
            return entrada.readLine();
        }
    }

    private static void verificar(boolean condicion, String error) {
        if (!condicion) {
            throw new AssertionError("[FALLO] " + error);
        }
    }
}