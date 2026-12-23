package securevault.proxy2;

import com.google.gson.Gson;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import securevault.proxy2.modelo.RespuestaServidor;

/**
 * Prueba de estrés del Firewall Perimetral del Proxy (Día 7 — Anti-DoS).
 * Reciclada y adaptada de ProxyRateLimitStressTest.java del proyecto original.
 *
 * Qué comprueba automáticamente sobre Sockets TCP reales (sin chocar con el puerto 8443):
 * 1) Ráfaga de peticiones (Rate Limiting): configura un tope de 5 peticiones cada 10 segundos
 *    y dispara 12 conexiones seguidas desde la misma IP. Las primeras 5 pasan al backend
 *    (stub Core) y las 7 sobrantes son bloqueadas de inmediato con 429_RATE_LIMIT
 *    SIN llegar nunca al Servidor Central (0 impactos extra al backend).
 * 2) Trama gigante (Anti-DoS de memoria): envía una línea que supera MAX_TRAMA_BYTES
 *    y verifica que el Proxy la corte en seco con 413_TRAMA_MUY_GRANDE.
 */
public final class TestEstresRateLimit {

    private static final Gson GSON = new Gson();
    private static final String LOOPBACK = "127.0.0.1";
    private static final int LIMITE_PERMITIDO = 5;
    private static final long VENTANA_MS = 10_000L;
    private static final int TOTAL_RAFAGA = 12;
    private static final int TIMEOUT_MS = 5_000;

    private TestEstresRateLimit() {
    }

    /**
     * Punto de entrada de la prueba de estrés. Puede ejecutarse directo desde NetBeans (Shift+F6)
     * siempre que SV_ACCESS_KEY_ID y SV_PSK_SECRET existan en las variables de entorno de Windows.
     */
    public static void main(String[] args) throws Exception {
        System.out.println("=== PRUEBA DE ESTRES DEL FIREWALL PROXY (RATE LIMITING Y ANTI-DoS) ===\n");

        probarRafagaRateLimiting();
        probarTramaGiganteAntiDos();

        System.out.println("\n=== [EXITO TOTAL] Firewall Anti-DoS del Proxy verificado al 100% ===");
    }

    /**
     * Levanta un "Core falso" (stub) que solo cuenta cuántas veces lo tocaron,
     * y un Proxy temporal con LimitadorTasaIP(5, 10s). Dispara 12 peticiones seguidas
     * y verifica que exactamente 5 lleguen al Core y 7 reboten en el Proxy con 429_RATE_LIMIT.
     */
    private static void probarRafagaRateLimiting() throws Exception {
        final AtomicInteger impactosEnCore = new AtomicInteger(0);
        ExecutorService pool = Executors.newCachedThreadPool();

        try (ServerSocket stubCore = new ServerSocket(0, 50, InetAddress.getByName(LOOPBACK));
             ServerSocket proxyTemporal = new ServerSocket(0, 50, InetAddress.getByName(LOOPBACK))) {

            int puertoStubCore = stubCore.getLocalPort();
            int puertoProxy = proxyTemporal.getLocalPort();

            // 1. Hilo del Core simulado: cada vez que el Proxy reenvía algo, suma 1 y responde OK
            arrancarAceptadorStubCore(stubCore, pool, impactosEnCore);

            // 2. Hilo del Proxy temporal con tope estricto de 5 peticiones cada 10 segundos
            ConectorServer conector = new ConectorServer(LOOPBACK, puertoStubCore);
            LimitadorTasaIP limitador = new LimitadorTasaIP(LIMITE_PERMITIDO, VENTANA_MS);
            arrancarAceptadorProxy(proxyTemporal, pool, conector, limitador);

            int permitidas = 0;
            int bloqueadas429 = 0;

            // 3. Disparamos la ráfaga de 12 conexiones seguidas desde 127.0.0.1
            for (int i = 1; i <= TOTAL_RAFAGA; i++) {
                RespuestaServidor resp = enviarTramaYSalir(puertoProxy, "{\"accion\":\"PING_" + i + "\"}");
                if (resp != null && resp.isExito()) {
                    permitidas++;
                } else if (resp != null && "429_RATE_LIMIT".equals(resp.getCodigo())) {
                    bloqueadas429++;
                } else {
                    throw new AssertionError("Código inesperado en petición #" + i + ": "
                            + (resp != null ? resp.getCodigo() : "null"));
                }
            }

            // 4. Validaciones estrictas: las bloqueadas JAMÁS debieron tocar al Core
            verificar(permitidas == LIMITE_PERMITIDO,
                    "Se esperaban exactamente " + LIMITE_PERMITIDO + " permitidas, llegaron " + permitidas);
            verificar(bloqueadas429 == (TOTAL_RAFAGA - LIMITE_PERMITIDO),
                    "Se esperaban " + (TOTAL_RAFAGA - LIMITE_PERMITIDO) + " bloqueadas con 429, llegaron " + bloqueadas429);
            verificar(impactosEnCore.get() == LIMITE_PERMITIDO,
                    "¡Las peticiones bloqueadas NO deben tocar el Core! Impactos reales=" + impactosEnCore.get());

            System.out.println("[OK] 1) Ráfaga Anti-DoS: " + permitidas + " permitidas, "
                    + bloqueadas429 + " bloqueadas con 429_RATE_LIMIT ("
                    + impactosEnCore.get() + " impactos al Core; 0 fugas).");
        } finally {
            pool.shutdownNow();
        }
    }

    /**
     * Comprueba el segundo escudo del Proxy: LectorTramaSeguro.
     * Envía una línea que rebasa Constantes.MAX_TRAMA_BYTES y verifica que el Proxy
     * corte la lectura sin agotar la memoria RAM y responda 413_TRAMA_MUY_GRANDE.
     */
    private static void probarTramaGiganteAntiDos() throws Exception {
        final AtomicInteger impactosEnCore = new AtomicInteger(0);
        ExecutorService pool = Executors.newCachedThreadPool();

        try (ServerSocket stubCore = new ServerSocket(0, 50, InetAddress.getByName(LOOPBACK));
             ServerSocket proxyTemporal = new ServerSocket(0, 50, InetAddress.getByName(LOOPBACK))) {

            arrancarAceptadorStubCore(stubCore, pool, impactosEnCore);
            ConectorServer conector = new ConectorServer(LOOPBACK, stubCore.getLocalPort());
            LimitadorTasaIP limitador = new LimitadorTasaIP(10, VENTANA_MS);
            arrancarAceptadorProxy(proxyTemporal, pool, conector, limitador);

            // Construimos una trama ligeramente superior al límite (MAX_TRAMA_BYTES + 1024 bytes)
            byte[] basuraGigante = new byte[Constantes.MAX_TRAMA_BYTES + 1024];
            for (int i = 0; i < basuraGigante.length - 1; i++) {
                basuraGigante[i] = 'A';
            }
            basuraGigante[basuraGigante.length - 1] = '\n';

            RespuestaServidor resp;
            try (Socket sock = new Socket(LOOPBACK, proxyTemporal.getLocalPort())) {
                sock.setSoTimeout(TIMEOUT_MS);
                try {
                    sock.getOutputStream().write(basuraGigante);
                    sock.getOutputStream().flush();
                } catch (IOException ignored) {
                    // Es normal si el Proxy corta el socket a la mitad en cuanto detecta exceso
                }
                BufferedReader entrada = new BufferedReader(
                        new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
                String linea = entrada.readLine();
                resp = linea != null ? GSON.fromJson(linea, RespuestaServidor.class) : null;
            }

            verificar(resp != null && !resp.isExito() && "413_TRAMA_MUY_GRANDE".equals(resp.getCodigo()),
                    "Se esperaba rechazo 413_TRAMA_MUY_GRANDE, recibido: "
                            + (resp != null ? resp.getCodigo() : "null"));
            verificar(impactosEnCore.get() == 0,
                    "Una trama gigante jamás debe reenviarse al Core. Impactos=" + impactosEnCore.get());

            System.out.println("[OK] 2) Escudo de buffer Anti-DoS: trama de "
                    + (basuraGigante.length / 1024) + " KB cortada con 413_TRAMA_MUY_GRANDE (0 impactos al Core).");
        } finally {
            pool.shutdownNow();
        }
    }

    /**
     * Lanza un hilo ligero que simula al Servidor Central contando cuántas veces recibe tráfico.
     */
    private static void arrancarAceptadorStubCore(
            final ServerSocket stubCore,
            final ExecutorService pool,
            final AtomicInteger impactosEnCore) {
        Thread hiloCore = new Thread(new Runnable() {
            @Override
            public void run() {
                while (!stubCore.isClosed()) {
                    try {
                        final Socket s = stubCore.accept();
                        pool.execute(new Runnable() {
                            @Override
                            public void run() {
                                try (Socket sock = s;
                                     BufferedReader in = new BufferedReader(
                                             new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
                                     PrintWriter out = new PrintWriter(
                                             new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8), true)) {
                                    in.readLine(); // Consume el SobreM2M firmado por ConectorServer
                                    impactosEnCore.incrementAndGet();
                                    out.println(GSON.toJson(RespuestaServidor.ok("Reenviado al Core", null)));
                                    out.flush();
                                } catch (IOException ignored) {
                                }
                            }
                        });
                    } catch (IOException ignored) {
                        break;
                    }
                }
            }
        }, "stub-core-test");
        hiloCore.setDaemon(true);
        hiloCore.start();
    }

    /**
     * Lanza un hilo ligero que atiende conexiones con el ManejadorClienteProxy REAL.
     */
    private static void arrancarAceptadorProxy(
            final ServerSocket proxyTemporal,
            final ExecutorService pool,
            final ConectorServer conector,
            final LimitadorTasaIP limitador) {
        Thread hiloProxy = new Thread(new Runnable() {
            @Override
            public void run() {
                while (!proxyTemporal.isClosed()) {
                    try {
                        Socket cliente = proxyTemporal.accept();
                        pool.execute(new ManejadorClienteProxy(cliente, conector, limitador));
                    } catch (IOException ignored) {
                        break;
                    }
                }
            }
        }, "proxy-stress-test");
        hiloProxy.setDaemon(true);
        hiloProxy.start();
    }

    /**
     * Abre un Socket cliente, manda una trama JSON de una línea y lee la RespuestaServidor.
     */
    private static RespuestaServidor enviarTramaYSalir(int puertoProxy, String lineaJson) throws IOException {
        try (Socket sock = new Socket(LOOPBACK, puertoProxy)) {
            sock.setSoTimeout(TIMEOUT_MS);
            PrintWriter out = new PrintWriter(
                    new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8), true);
            BufferedReader in = new BufferedReader(
                    new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
            out.println(lineaJson);
            out.flush();
            String lineaResp = in.readLine();
            return lineaResp != null ? GSON.fromJson(lineaResp, RespuestaServidor.class) : null;
        }
    }

    private static void verificar(boolean condicion, String mensajeError) {
        if (!condicion) {
            throw new AssertionError("[FALLO] " + mensajeError);
        }
    }
}
