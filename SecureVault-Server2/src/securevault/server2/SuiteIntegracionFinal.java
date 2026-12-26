package securevault.server2;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.crypto.SecretKey;
import securevault.server2.dao.BitacoraDAO;
import securevault.server2.dao.ConexionBD;
import securevault.server2.dao.OrdenDAO;
import securevault.server2.dao.TokenRevocadoDAO;
import securevault.server2.dao.UsuarioDAO;
import securevault.server2.dominio.NombreUsuario;
import securevault.server2.modelo.PayloadInterno;
import securevault.server2.modelo.RespuestaServidor;
import securevault.server2.modelo.SobreM2M;
import securevault.server2.modelo.TramaCliente;
import securevault.server2.modelo.Usuario;
import securevault.server2.red.Constantes;
import securevault.server2.red.EnrutadorCore;
import securevault.server2.red.ManejadorProxyServer;
import securevault.server2.seguridad.AlmacenDesafiosMFA;
import securevault.server2.seguridad.AlmacenLlavesCore;
import securevault.server2.seguridad.ControlIntentosLogin;
import securevault.server2.seguridad.CryptoAESUtil;
import securevault.server2.seguridad.CryptoRSAUtil;
import securevault.server2.seguridad.FirmaDigitalUtil;
import securevault.server2.seguridad.HmacUtil;
import securevault.server2.seguridad.ServicioAutenticacionCore;
import securevault.server2.seguridad.ServicioBitacoraCore;
import securevault.server2.seguridad.ServicioOrdenesServidor;
import securevault.server2.seguridad.TokenUtil;

/**
 * Suite de Integración Completa y Pentesting Controlado sobre Sockets TCP reales (Días 7 y 8).
 * Reciclada y adaptada de FullSystemIntegrationAndPentestSuite.java del proyecto original.
 *
 * Levanta el Core real en un puerto temporal de 127.0.0.1 (no choca con CoreServer en 9090),
 * conectado a la base de datos real securevault2_db (usuario de menor privilegio), y valida:
 * 1) Aduana Zero-Trust M2M: tráfico sin firma HMAC-SHA256 es rechazado (401_HMAC_INVALIDO).
 * 2) Anti-Sniffing Bidireccional: comprueba en el texto crudo del socket que la respuesta
 *    del Core viaja CIFRADA con AES + IV nuevo (cero tokens ni montos en claro).
 * 3) Flujo Operador -> Autorizador -> Auditor: creación firmada con SHA256withRSA,
 *    verificación de firma del solicitante al listar pendientes, y rechazo RBAC cruzado.
 * 4) Prueba de Pentesting 3A (Integridad de Token): alterar 1 carácter del payload del token
 *    (cambiar OPERADOR por AUDITOR) es rechazado de inmediato con 401_NO_AUTORIZADO.
 * 5) Prueba de Pentesting 3B (No Repudio): invertir 1 bit de la firma RSA de una orden
 *    es rechazado de inmediato con 403_FIRMA_INVALIDA.
 * 6) Revocación real en LOGOUT: tras cerrar sesión, reusar ese token devuelve 401_NO_AUTORIZADO.
 * 7) Auditoría forense SHA-256: AUDITAR_BITACORA verifica toda la cadena desde GENESIS.
 *
 * NOTA DE SEGURIDAD: Cero contraseñas ni PINs escritos en el código fuente.
 */
public final class SuiteIntegracionFinal {

    private static final Gson GSON = new Gson();
    private static final String LOOPBACK = "127.0.0.1";
    private static final int TIMEOUT_MS = 5_000;

    private SuiteIntegracionFinal() {
    }

    /**
     * Ejecuta las 7 pruebas de integración y seguridad de extremo a extremo.
     */
    public static void main(String[] args) throws Exception {
        System.out.println("=== SUITE DE INTEGRACION COMPLETA Y PENTESTING CONTROLADO (FASE 7) ===\n");

        // Leemos las credenciales M2M únicamente desde variables de entorno (cero secretos en código)
        String accessKeyId = leerEnvRequerida(Constantes.ENV_ACCESS_KEY_ID);
        String pskSecret = leerEnvRequerida(Constantes.ENV_PSK_SECRET);

        // Cargamos las llaves RSA del Core y la llave privada local de operador1 (Día 2)
        AlmacenLlavesCore almacenCore = AlmacenLlavesCore.cargarDesdeDisco();
        PrivateKey privOperador = cargarLlavePrivadaUsuario("operador1_privada.key");

        ExecutorService pool = Executors.newCachedThreadPool();

        try (ConexionBD conexionBD = new ConexionBD();
             ServerSocket coreTemporal = new ServerSocket(0, 50, InetAddress.getByName(LOOPBACK))) {

            int puertoCore = coreTemporal.getLocalPort();

            // Ensamblamos los mismos servicios reales que usa CoreServer.java
            UsuarioDAO usuarioDAO = new UsuarioDAO(conexionBD);
            TokenRevocadoDAO tokenDAO = new TokenRevocadoDAO(conexionBD);
            OrdenDAO ordenDAO = new OrdenDAO(conexionBD);
            BitacoraDAO bitacoraDAO = new BitacoraDAO(conexionBD);

            ServicioAutenticacionCore servicioAuth = new ServicioAutenticacionCore(
                    usuarioDAO, tokenDAO, new AlmacenDesafiosMFA(),
                    new ControlIntentosLogin(), bitacoraDAO);
            ServicioOrdenesServidor servicioOrdenes = new ServicioOrdenesServidor(
                    ordenDAO, usuarioDAO, bitacoraDAO);
            ServicioBitacoraCore servicioBitacora = new ServicioBitacoraCore(bitacoraDAO);

            final EnrutadorCore enrutador = new EnrutadorCore(
                    almacenCore, servicioAuth, servicioOrdenes, servicioBitacora);

            // Arrancamos el hilo aceptador con el ManejadorProxyServer REAL
            arrancarAceptadorCore(coreTemporal, pool, accessKeyId, enrutador);

            // Consultamos los IDs reales de nuestros 3 usuarios semilla en MySQL
            Usuario op = usuarioDAO.buscarPorUsername(NombreUsuario.of("operador1"));
            Usuario aut = usuarioDAO.buscarPorUsername(NombreUsuario.of("autorizador1"));
            Usuario aud = usuarioDAO.buscarPorUsername(NombreUsuario.of("auditor1"));
            verificar(op != null && aut != null && aud != null,
                    "Faltan usuarios semilla (operador1/autorizador1/auditor1) en securevault2_db.");

            // --- PRUEBA 1: Tráfico directo sin SobreM2M (Zero-Trust) -> 401_HMAC_INVALIDO ---
            String respCrudaSinHmac = enviarLineaCruda(puertoCore, "{\"accion\":\"GET_PUBLIC_KEY\"}");
            RespuestaServidor respSinHmac = GSON.fromJson(respCrudaSinHmac, RespuestaServidor.class);
            verificar(respSinHmac != null && !respSinHmac.isExito()
                    && "401_HMAC_INVALIDO".equals(respSinHmac.getCodigo()),
                    "El Core debió rechazar tráfico directo sin HMAC con 401_HMAC_INVALIDO.");
            System.out.println("[OK] 1) Aduana Zero-Trust M2M: tráfico sin firma HMAC rechazado ("
                    + respSinHmac.getCodigo() + ").");

            // --- PRUEBA 2: GET_PUBLIC_KEY por canal M2M firmado ---
            String lineaPub = enviarViaM2M(
                    puertoCore, accessKeyId, pskSecret,
                    "{\"accion\":\"" + Constantes.ACCION_GET_PUBLIC_KEY + "\"}");
            RespuestaServidor respPub = GSON.fromJson(lineaPub, RespuestaServidor.class);
            verificar(respPub != null && respPub.isExito() && respPub.getDatos() instanceof String,
                    "GET_PUBLIC_KEY por canal M2M debió responder con la llave pública RSA.");
            PublicKey llavePublicaCore = CryptoRSAUtil.base64ALlavePublica((String) respPub.getDatos());
            System.out.println("[OK] 2) Handshake M2M + GET_PUBLIC_KEY verificado correctamente.");

            // Emitimos tokens de prueba firmados con SV_TOKEN_SECRET (sin hardcodear passwords)
            String tokenOp = TokenUtil.generarToken(op.getIdUsuario(), "operador1", "OPERADOR");
            String tokenAut = TokenUtil.generarToken(aut.getIdUsuario(), "autorizador1", "AUTORIZADOR");
            String tokenAud = TokenUtil.generarToken(aud.getIdUsuario(), "auditor1", "AUDITOR");

            // --- PRUEBA 3: CREAR_ORDEN cifrada (IDA y VUELTA) + comprobación Anti-Sniffing ---
            String monto = "19500.00";
            String beneficiario = "Empresa Receptora E2E SA";
            String descripcion = "Transferencia critica validada en SuiteIntegracionFinal";
            String documento = "REF-SUITE-FASE7";
            String cadenaCanonica = monto + "|" + beneficiario + "|" + descripcion + "|" + documento;
            String firmaOp = FirmaDigitalUtil.firmar(
                    cadenaCanonica.getBytes(StandardCharsets.UTF_8), privOperador);

            Map<String, String> datosOrden = new LinkedHashMap<>();
            datosOrden.put("monto", monto);
            datosOrden.put("beneficiario", beneficiario);
            datosOrden.put("descripcion", descripcion);
            datosOrden.put("documentoRespaldo", documento);

            IntercambioCifrado resCrear = enviarHibridoViaM2M(
                    puertoCore, accessKeyId, pskSecret, llavePublicaCore,
                    Constantes.ACCION_CREAR_ORDEN, tokenOp, datosOrden, firmaOp);

            // Comprobación Anti-Sniffing en el cable: la respuesta cruda DEBE viajar cifrada
            verificar(resCrear.respuestaViajoCifrada,
                    "La respuesta del Core debió viajar cifrada con AES + IV nuevo (Anti-Sniffing).");
            verificar(!resCrear.respuestaCrudaEnCable.contains("19500")
                    && !resCrear.respuestaCrudaEnCable.contains("PENDIENTE"),
                    "¡Fuga de texto plano! La trama de vuelta no debe mostrar montos ni estados en claro.");
            verificar(resCrear.respuesta.isExito(),
                    "CREAR_ORDEN firmada por operador1 falló: " + resCrear.respuesta.getMensaje());
            @SuppressWarnings("unchecked")
            long idOrdenCreada = ((Number) ((Map<String, Object>) resCrear.respuesta.getDatos())
                    .get("idOrden")).longValue();
            System.out.println("[OK] 3) Anti-Sniffing Bidireccional + CREAR_ORDEN (#" + idOrdenCreada
                    + "): ida y vuelta cifradas verificadas en cable (0 texto plano).");

            // --- PRUEBA 4: AUTORIZADOR lista pendientes y confirma firma del solicitante ---
            IntercambioCifrado resListarAut = enviarHibridoViaM2M(
                    puertoCore, accessKeyId, pskSecret, llavePublicaCore,
                    Constantes.ACCION_LISTAR_ORDENES, tokenAut,
                    Collections.<String, String>emptyMap(), null);
            verificar(resListarAut.respuestaViajoCifrada && resListarAut.respuesta.isExito(),
                    "AUTORIZADOR debió poder listar órdenes pendientes cifradas.");
            boolean ordenEncontradaConFirmaValida = false;
            if (resListarAut.respuesta.getDatos() instanceof List) {
                for (Object item : (List<?>) resListarAut.respuesta.getDatos()) {
                    if (item instanceof Map) {
                        Map<?, ?> mapa = (Map<?, ?>) item;
                        Number id = (Number) mapa.get("idOrden");
                        Boolean firmaOk = (Boolean) mapa.get("firmaSolicitanteValida");
                        if (id != null && id.longValue() == idOrdenCreada && Boolean.TRUE.equals(firmaOk)) {
                            ordenEncontradaConFirmaValida = true;
                            break;
                        }
                    }
                }
            }
            verificar(ordenEncontradaConFirmaValida,
                    "La orden #" + idOrdenCreada + " debió aparecer al Autorizador con firmaSolicitanteValida=true.");
            System.out.println("[OK] 4) Flujo Autorizador: orden #" + idOrdenCreada
                    + " listada cifrada y firma RSA del solicitante validada por el Core.");

            // --- PRUEBA 5 (PENTESTING 3A): Alterar 1 carácter del payload del Token -> 401 ---
            String[] partesToken = tokenOp.split("\\.", -1);
            String payloadOriginal = new String(
                    Base64.getUrlDecoder().decode(partesToken[1]), StandardCharsets.UTF_8);
            String payloadEscalado = payloadOriginal.replace("OPERADOR", "AUDITOR");
            String tokenFalsificado = partesToken[0] + "."
                    + Base64.getUrlEncoder().withoutPadding()
                            .encodeToString(payloadEscalado.getBytes(StandardCharsets.UTF_8))
                    + "." + partesToken[2];

            IntercambioCifrado resTokenFalso = enviarHibridoViaM2M(
                    puertoCore, accessKeyId, pskSecret, llavePublicaCore,
                    Constantes.ACCION_CONSULTAR_BITACORA, tokenFalsificado,
                    Collections.<String, String>emptyMap(), null);
            verificar(!resTokenFalso.respuesta.isExito()
                    && "401_NO_AUTORIZADO".equals(resTokenFalso.respuesta.getCodigo()),
                    "Token adulterado debió rechazarse con 401_NO_AUTORIZADO, llegó: "
                            + resTokenFalso.respuesta.getCodigo());
            System.out.println("[OK] 5) Pentest Prueba 3A (Token alterado 1 rol): rechazado de inmediato ("
                    + resTokenFalso.respuesta.getCodigo() + ").");

            // --- PRUEBA 6 (PENTESTING 3B): Invertir 1 BIT en la firma RSA -> 403_FIRMA_INVALIDA ---
            byte[] bytesFirmaAlterada = Base64.getDecoder().decode(firmaOp);
            bytesFirmaAlterada[0] ^= 0x01; // Flip de exactamente 1 bit
            String firma1BitAlterada = Base64.getEncoder().encodeToString(bytesFirmaAlterada);

            IntercambioCifrado resFirmaMala = enviarHibridoViaM2M(
                    puertoCore, accessKeyId, pskSecret, llavePublicaCore,
                    Constantes.ACCION_CREAR_ORDEN, tokenOp, datosOrden, firma1BitAlterada);
            verificar(!resFirmaMala.respuesta.isExito()
                    && "403_FIRMA_INVALIDA".equals(resFirmaMala.respuesta.getCodigo()),
                    "Firma RSA con 1 bit alterado debió rechazarse con 403_FIRMA_INVALIDA, llegó: "
                            + resFirmaMala.respuesta.getCodigo());
            System.out.println("[OK] 6) Pentest Prueba 3B (Firma RSA alterada 1 bit): rechazada de inmediato ("
                    + resFirmaMala.respuesta.getCodigo() + ").");

            // --- PRUEBA 7: Revocación real en LOGOUT y bloqueo de reutilización ---
            IntercambioCifrado resLogout = enviarHibridoViaM2M(
                    puertoCore, accessKeyId, pskSecret, llavePublicaCore,
                    Constantes.ACCION_LOGOUT, tokenOp,
                    Collections.<String, String>emptyMap(), null);
            verificar(resLogout.respuesta.isExito(), "LOGOUT válido debió tener éxito.");

            IntercambioCifrado resReuso = enviarHibridoViaM2M(
                    puertoCore, accessKeyId, pskSecret, llavePublicaCore,
                    Constantes.ACCION_LISTAR_ORDENES, tokenOp,
                    Collections.<String, String>emptyMap(), null);
            verificar(!resReuso.respuesta.isExito()
                    && "401_NO_AUTORIZADO".equals(resReuso.respuesta.getCodigo()),
                    "Token revocado tras LOGOUT debió ser rechazado con 401_NO_AUTORIZADO.");
            System.out.println("[OK] 7) Revocación en LOGOUT: token guardado en tokens_revocados y reuso bloqueado ("
                    + resReuso.respuesta.getCodigo() + ").");

            // --- PRUEBA 8: AUDITOR ejecuta AUDITAR_BITACORA (cadena SHA-256 íntegra) ---
            IntercambioCifrado resAudit = enviarHibridoViaM2M(
                    puertoCore, accessKeyId, pskSecret, llavePublicaCore,
                    Constantes.ACCION_AUDITAR_BITACORA, tokenAud,
                    Collections.<String, String>emptyMap(), null);
            verificar(resAudit.respuestaViajoCifrada && resAudit.respuesta.isExito(),
                    "AUDITAR_BITACORA como AUDITOR debió responder cifrado y con éxito.");
            @SuppressWarnings("unchecked")
            Map<String, Object> mapaAudit = (Map<String, Object>) resAudit.respuesta.getDatos();
            verificar(Boolean.TRUE.equals(mapaAudit.get("cadenaIntegra")),
                    "La cadena SHA-256 de bitacora_seguridad marcó ruptura inesperada: "
                            + mapaAudit.get("mensajeDetalle"));
            System.out.println("[OK] 8) Auditoría Forense SHA-256: cadena íntegra ("
                    + ((Number) mapaAudit.get("totalRegistros")).intValue()
                    + " eventos verificados desde GENESIS).");

            // --- PRUEBA 9: JSON sin cifrar malformado (accion no string) -> 400_CIFRADO_REQUERIDO ---
            String respMalformada = enviarViaM2M(puertoCore, accessKeyId, pskSecret, "{\"accion\":123}");
            RespuestaServidor rMal = GSON.fromJson(respMalformada, RespuestaServidor.class);
            verificar(rMal != null && !rMal.isExito()
                    && "400_CIFRADO_REQUERIDO".equals(rMal.getCodigo()),
                    "JSON malformado sin cifrar debió responder 400_CIFRADO_REQUERIDO.");
            System.out.println("[OK] 9) Trama malformada sin cifrar rechazada sin excepción ("
                    + rMal.getCodigo() + ").");

            // --- PRUEBA 10: Adjunto .pdf con Magic Bytes falsos (ejecutable MZ...) -> 400_BAD_REQUEST ---
            String tokenOp2 = TokenUtil.generarToken(op.getIdUsuario(), "operador1", "OPERADOR");
            String falsoPdfB64 = Base64.getEncoder().encodeToString(new byte[]{'M', 'Z', 0x00, 0x01, 0x02});
            String docFalso = "ARCHIVO:factura_falsa.pdf:" + falsoPdfB64;
            String cadenaDocFalso = monto + "|" + beneficiario + "|" + descripcion + "|" + docFalso;
            String firmaDocFalso = FirmaDigitalUtil.firmar(
                    cadenaDocFalso.getBytes(StandardCharsets.UTF_8), privOperador);
            Map<String, String> datosDocFalso = new LinkedHashMap<>(datosOrden);
            datosDocFalso.put("documentoRespaldo", docFalso);
            IntercambioCifrado resDocFalso = enviarHibridoViaM2M(
                    puertoCore, accessKeyId, pskSecret, llavePublicaCore,
                    Constantes.ACCION_CREAR_ORDEN, tokenOp2, datosDocFalso, firmaDocFalso);
            verificar(!resDocFalso.respuesta.isExito()
                    && "400_BAD_REQUEST".equals(resDocFalso.respuesta.getCodigo()),
                    "PDF falso (Magic Bytes MZ) debió rechazarse con 400_BAD_REQUEST, llegó: "
                            + resDocFalso.respuesta.getCodigo());
            System.out.println("[OK] 10) Magic Bytes: .pdf falso (MZ) rechazado ("
                    + resDocFalso.respuesta.getCodigo() + ").");

            enviarHibridoViaM2M(
                    puertoCore, accessKeyId, pskSecret, llavePublicaCore,
                    Constantes.ACCION_LOGOUT, tokenOp2,
                    Collections.<String, String>emptyMap(), null);

            System.out.println("\n=== [EXITO TOTAL] Las 10 pruebas de Integración y Pentesting pasaron al 100% ===");
        } finally {
            pool.shutdownNow();
        }
    }

    /**
     * Lanza el bucle del servidor temporal atendiendo cada conexión con ManejadorProxyServer REAL.
     */
    private static void arrancarAceptadorCore(
            final ServerSocket coreTemporal,
            final ExecutorService pool,
            final String accessKeyEsperado,
            final EnrutadorCore enrutador) {
        Thread hilo = new Thread(new Runnable() {
            @Override
            public void run() {
                while (!coreTemporal.isClosed()) {
                    try {
                        Socket s = coreTemporal.accept();
                        pool.execute(new ManejadorProxyServer(s, accessKeyEsperado, enrutador));
                    } catch (IOException ignored) {
                        break;
                    }
                }
            }
        }, "sv-suite-core");
        hilo.setDaemon(true);
        hilo.start();
    }

    /**
     * Simula el canal completo Cliente -> Proxy -> Core:
     * 1) Cifra el PayloadInterno con una clave AES-128 desechable + IV y protege la clave con RSA del Core.
     * 2) Envuelve la TramaCliente en un SobreM2M firmado con HmacSHA256.
     * 3) Recibe la línea cruda del Core, verifica si viajó cifrada con AES + IV nuevo y la descifra.
     */
    private static IntercambioCifrado enviarHibridoViaM2M(
            int puertoCore,
            String accessKeyId,
            String pskSecret,
            PublicKey llavePublicaCore,
            String accion,
            String token,
            Map<String, String> datos,
            String firmaDigital) throws Exception {

        SecretKey claveAes = CryptoAESUtil.generarClaveAES();
        byte[] claveAesBytes = claveAes.getEncoded();
        byte[] ivPeticion = CryptoAESUtil.generarIV();

        try {
            PayloadInterno payload = new PayloadInterno(accion, token, datos, firmaDigital);
            String payloadCifrado = CryptoAESUtil.cifrarAES(GSON.toJson(payload), claveAes, ivPeticion);
            byte[] claveAesCifrada = CryptoRSAUtil.cifrarRSA(claveAesBytes, llavePublicaCore);

            TramaCliente trama = new TramaCliente(
                    Base64.getEncoder().encodeToString(claveAesCifrada),
                    Base64.getEncoder().encodeToString(ivPeticion),
                    payloadCifrado);

            String lineaRespuestaCruda = enviarViaM2M(puertoCore, accessKeyId, pskSecret, GSON.toJson(trama));

            JsonElement elem = JsonParser.parseString(lineaRespuestaCruda);
            JsonObject obj = elem.getAsJsonObject();
            if (obj.has("iv") && obj.has("payloadCifradoAES")
                    && !obj.get("iv").isJsonNull() && !obj.get("payloadCifradoAES").isJsonNull()) {
                TramaCliente tramaResp = GSON.fromJson(obj, TramaCliente.class);
                byte[] ivResp = Base64.getDecoder().decode(tramaResp.getIv().trim());
                try {
                    String respPlana = CryptoAESUtil.descifrarAES(
                            tramaResp.getPayloadCifradoAES(), claveAes, ivResp);
                    RespuestaServidor resp = GSON.fromJson(respPlana, RespuestaServidor.class);
                    return new IntercambioCifrado(resp, lineaRespuestaCruda, true);
                } finally {
                    Arrays.fill(ivResp, (byte) 0);
                }
            }

            RespuestaServidor respPlana = GSON.fromJson(obj, RespuestaServidor.class);
            return new IntercambioCifrado(respPlana, lineaRespuestaCruda, false);
        } finally {
            Arrays.fill(claveAesBytes, (byte) 0);
            Arrays.fill(ivPeticion, (byte) 0);
        }
    }

    /**
     * Envuelve una trama JSON de cliente en un SobreM2M con timestamp y firma HmacSHA256
     * (idéntico a lo que hace ConectorServer en SecureVault-Proxy2) y lo envía por Socket TCP.
     */
    private static String enviarViaM2M(
            int puertoCore, String accessKeyId, String pskSecret, String tramaClienteJson) throws Exception {
        String mensajeB64 = Base64.getEncoder()
                .encodeToString(tramaClienteJson.getBytes(StandardCharsets.UTF_8));
        long ts = System.currentTimeMillis();
        SobreM2M sobre = new SobreM2M(accessKeyId, ts, mensajeB64, null);
        String hmac = HmacUtil.calcularHmac(sobre.obtenerCadenaCanonica(), pskSecret);
        sobre.setFirmaHmacSHA256(hmac);
        return enviarLineaCruda(puertoCore, GSON.toJson(sobre));
    }

    /**
     * Envía una línea JSON cruda terminada en '\n' por Socket TCP y devuelve la respuesta cruda.
     */
    private static String enviarLineaCruda(int puerto, String linea) throws IOException {
        try (Socket sock = new Socket(LOOPBACK, puerto)) {
            sock.setSoTimeout(TIMEOUT_MS);
            PrintWriter out = new PrintWriter(
                    new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8), true);
            BufferedReader in = new BufferedReader(
                    new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
            out.println(linea);
            out.flush();
            String resp = in.readLine();
            if (resp == null) {
                throw new IOException("El Core cerró el socket sin responder.");
            }
            return resp;
        }
    }

    /**
     * Carga una llave privada local de pruebas desde llaves_locales/ buscando en las rutas estándar.
     */
    private static PrivateKey cargarLlavePrivadaUsuario(String nombreArchivo) throws Exception {
        String[] rutas = {
            "llaves_locales/" + nombreArchivo,
            "SecureVault-Server2/llaves_locales/" + nombreArchivo
        };
        for (String r : rutas) {
            Path p = Paths.get(r);
            if (Files.isRegularFile(p)) {
                byte[] bytes = Files.readAllBytes(p);
                try {
                    String b64 = new String(bytes, StandardCharsets.UTF_8).trim();
                    return CryptoRSAUtil.base64ALlavePrivada(b64);
                } finally {
                    Arrays.fill(bytes, (byte) 0);
                }
            }
        }
        throw new IOException("No se encontró el archivo de llave local: " + nombreArchivo);
    }

    private static String leerEnvRequerida(String nombre) {
        String valor = System.getenv(nombre);
        if (valor == null || valor.trim().isEmpty()) {
            throw new IllegalStateException("Falta variable de entorno requerida: " + nombre);
        }
        return valor.trim();
    }

    private static void verificar(boolean condicion, String error) {
        if (!condicion) {
            throw new AssertionError("[FALLO] " + error);
        }
    }

    /**
     * Resultado de un intercambio cifrado que guarda también el texto crudo visto en el cable
     * para comprobar Anti-Sniffing.
     */
    private static final class IntercambioCifrado {
        final RespuestaServidor respuesta;
        final String respuestaCrudaEnCable;
        final boolean respuestaViajoCifrada;

        IntercambioCifrado(RespuestaServidor respuesta, String respuestaCrudaEnCable, boolean respuestaViajoCifrada) {
            this.respuesta = respuesta;
            this.respuestaCrudaEnCable = respuestaCrudaEnCable;
            this.respuestaViajoCifrada = respuestaViajoCifrada;
        }
    }
}
