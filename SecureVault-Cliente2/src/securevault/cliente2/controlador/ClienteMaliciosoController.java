package securevault.cliente2.controlador;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javafx.collections.FXCollections;
import javafx.concurrent.Task;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.Initializable;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import securevault.cliente2.modelo.RespuestaServidor;
import securevault.cliente2.red.ClienteTransporteHibrido;
import securevault.cliente2.red.Constantes;
import securevault.cliente2.seguridad.CryptoRSAUtil;
import securevault.cliente2.seguridad.FirmaDigitalUtil;
import securevault.cliente2.seguridad.GestorLlavesLocal;

/**
 * Controlador FXML de pentesting controlado modelado a partir de
 * {@code EjemploJWTFX.controladores.ClienteMalisiosoController}.
 *
 * No almacena tokens, contraseñas ni llaves privadas en el código fuente.
 * Permite ejecutar pruebas reproducibles contra SecureVault2 (Proxy :8443 y Core :9090).
 */
public class ClienteMaliciosoController implements Initializable {

    public static final String ESCENARIO_3A = "3A — Token manipulado (escalamiento OPERADOR → AUDITOR)";
    public static final String ESCENARIO_3B = "3B — Token alg:\"none\" (downgrade JWT)";
    public static final String ESCENARIO_3C = "3C — Firma digital SHA256withRSA alterada (1 bit flip)";
    public static final String ESCENARIO_3D = "3D — Bypass de Proxy directo al Core sin HMAC (puerto 9090)";
    public static final String ESCENARIO_3E = "3E — Ráfaga Rate Limit al Proxy (25 peticiones rápidas)";

    private static final String ALG_NONE_HEADER = "{\"alg\":\"none\",\"typ\":\"JWT\"}";
    private static final Pattern PATRON_ROL =
            Pattern.compile("(\"rol\"\\s*:\\s*\")(OPERADOR|AUTORIZADOR)(\")");
    private static final int TIMEOUT_DIRECTO_MS = 5_000;
    private static final int TOTAL_RAFAGA_DOS = 25;

    private final GestorLlavesLocal gestorLlaves = new GestorLlavesLocal();

    @FXML private ComboBox<String> cbEscenario;
    @FXML private TextField tf_targetHost;
    @FXML private TextField tf_targetPort;
    @FXML private TextField tf_ingresarToken;
    @FXML private TextField tf_firmaOpcional;
    @FXML private Button btnCargarLlave;
    @FXML private Button btnLimpiarLlave;
    @FXML private Label lblLlave;
    @FXML private Button btnEjecutar;
    @FXML private TextArea ta_resultadoAtaque;

    @Override
    public void initialize(URL url, ResourceBundle rb) {
        cbEscenario.setItems(FXCollections.observableArrayList(
                ESCENARIO_3A, ESCENARIO_3B, ESCENARIO_3C, ESCENARIO_3D, ESCENARIO_3E));
        cbEscenario.getSelectionModel().selectFirst();
        tf_targetHost.setText(Constantes.HOST_LOCAL);
        tf_targetPort.setText(String.valueOf(Constantes.PUERTO_PROXY));

        cbEscenario.getSelectionModel().selectedItemProperty().addListener((obs, anterior, nuevo) -> {
            if (ESCENARIO_3D.equals(nuevo)) {
                tf_targetPort.setText(String.valueOf(Constantes.PUERTO_SERVER));
            } else if (ESCENARIO_3D.equals(anterior)) {
                tf_targetPort.setText(String.valueOf(Constantes.PUERTO_PROXY));
            }
        });
    }

    @FXML
    private void handleCargarLlave() {
        FileChooser fc = new FileChooser();
        fc.setTitle("Seleccionar llave privada local (.key) para prueba 3C");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("Llaves privadas (*.key)", "*.key"));
        Window ventana = btnCargarLlave.getScene() != null ? btnCargarLlave.getScene().getWindow() : null;
        File archivo = fc.showOpenDialog(ventana);
        if (archivo != null) {
            try {
                gestorLlaves.establecerArchivoLlave(archivo);
                lblLlave.setText("Llave seleccionada: " + archivo.getName());
            } catch (IllegalArgumentException ex) {
                lblLlave.setText("Error: " + ex.getMessage());
            }
        }
    }

    @FXML
    private void handleLimpiarLlave() {
        gestorLlaves.limpiarSeleccion();
        lblLlave.setText("Sin llave local (se generará firma temporal alterada)");
    }

    @FXML
    private void btn_realizarAtaque(ActionEvent event) {
        final String escenario = cbEscenario.getSelectionModel().getSelectedItem();
        final String host = recortar(tf_targetHost.getText(), Constantes.HOST_LOCAL);
        final String puertoDefecto = ESCENARIO_3D.equals(escenario)
                ? String.valueOf(Constantes.PUERTO_SERVER)
                : String.valueOf(Constantes.PUERTO_PROXY);
        final String textoPuerto = recortar(tf_targetPort.getText(), puertoDefecto);
        final String token = recortar(tf_ingresarToken.getText(), "");
        final String firmaOpcional = recortar(tf_firmaOpcional.getText(), "");

        if (escenario == null) {
            ta_resultadoAtaque.setText("Error: Selecciona un escenario de ataque.");
            return;
        }
        final int puerto;
        try {
            puerto = Integer.parseInt(textoPuerto);
            if (puerto < 1 || puerto > 65535) {
                throw new NumberFormatException("rango");
            }
        } catch (NumberFormatException ex) {
            ta_resultadoAtaque.setText("Error: Puerto inválido (" + textoPuerto + ").");
            return;
        }
        if ((ESCENARIO_3A.equals(escenario) || ESCENARIO_3B.equals(escenario) || ESCENARIO_3C.equals(escenario))
                && token.isEmpty()) {
            ta_resultadoAtaque.setText(
                    "Error: Pega un token vigente obtenido en sesión para ejecutar " + escenario + ".");
            return;
        }

        btnEjecutar.setDisable(true);
        ta_resultadoAtaque.setText("Ejecutando escenario: " + escenario + " contra " + host + ":" + puerto + " ...");

        Task<String> tarea = new Task<String>() {
            @Override
            protected String call() throws Exception {
                return ejecutarEscenario(escenario, host, puerto, token, firmaOpcional);
            }
        };
        tarea.setOnSucceeded(e -> {
            btnEjecutar.setDisable(false);
            ta_resultadoAtaque.setText(tarea.getValue());
        });
        tarea.setOnFailed(e -> {
            btnEjecutar.setDisable(false);
            Throwable ex = tarea.getException();
            ta_resultadoAtaque.setText("ERROR ejecutando prueba: "
                    + (ex == null ? "desconocido" : ex.getClass().getSimpleName() + ": " + ex.getMessage()));
        });

        Thread hilo = new Thread(tarea, "sv2-pentest-worker");
        hilo.setDaemon(true);
        hilo.start();
    }

    private String ejecutarEscenario(
            String escenario, String host, int puerto, String token, String firmaOpcional) throws Exception {
        if (ESCENARIO_3D.equals(escenario)) {
            return simularBypassProxySinHmac(host, puerto);
        }
        if (ESCENARIO_3E.equals(escenario)) {
            return simularRafagaRateLimit(host, puerto);
        }

        ClienteTransporteHibrido transporte = new ClienteTransporteHibrido(host, puerto);

        if (ESCENARIO_3A.equals(escenario)) {
            String tokenAdulterado = simularEscalamientoRol(token);
            RespuestaServidor resp = enviarConToken(
                    transporte, Constantes.ACCION_CONSULTAR_BITACORA, tokenAdulterado,
                    Collections.<String, String>emptyMap(), null);
            return formatearRespuesta(
                    ESCENARIO_3A,
                    "Token manipulado (" + enmascararToken(tokenAdulterado)
                    + ") enviado a CONSULTAR_BITACORA.\nEsperado: 401_NO_AUTORIZADO.",
                    resp);
        }

        if (ESCENARIO_3B.equals(escenario)) {
            String tokenAlgNone = simularAtaqueAlgNone(token);
            RespuestaServidor resp = enviarConToken(
                    transporte, Constantes.ACCION_CONSULTAR_BITACORA, tokenAlgNone,
                    Collections.<String, String>emptyMap(), null);
            return formatearRespuesta(
                    ESCENARIO_3B,
                    "Token sin firma alg:\"none\" (" + enmascararToken(tokenAlgNone)
                    + ") enviado a CONSULTAR_BITACORA.\nEsperado: 401_NO_AUTORIZADO.",
                    resp);
        }

        if (ESCENARIO_3C.equals(escenario)) {
            return simularFirmaAlterada(transporte, token, firmaOpcional);
        }

        throw new IllegalArgumentException("Escenario no reconocido: " + escenario);
    }

    /**
     * Replica la manipulación JWT de {@code EjemploJWTFX}: altera el claim {@code rol}
     * hacia {@code AUDITOR} conservando la firma original para verificar su rechazo en el Core.
     */
    public static String simularEscalamientoRol(String tokenOriginal) {
        String[] partes = separarJwt(tokenOriginal);
        String payloadJson = new String(Base64.getUrlDecoder().decode(partes[1]), StandardCharsets.UTF_8);
        String alterado;
        Matcher m = PATRON_ROL.matcher(payloadJson);
        if (m.find()) {
            alterado = m.replaceFirst("$1AUDITOR$3");
        } else if (payloadJson.contains("OPERADOR")) {
            alterado = payloadJson.replace("OPERADOR", "AUDITOR");
        } else if (payloadJson.contains("AUTORIZADOR")) {
            alterado = payloadJson.replace("AUTORIZADOR", "AUDITOR");
        } else {
            alterado = payloadJson.replace("AUDITOR", "ADMIN");
        }
        String payloadB64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(alterado.getBytes(StandardCharsets.UTF_8));
        return partes[0] + "." + payloadB64 + "." + partes[2];
    }

    /**
     * Construye un token JWT degradado con {@code alg:"none"} y firma vacía.
     */
    public static String simularAtaqueAlgNone(String tokenOriginal) {
        String[] partes = separarJwt(tokenOriginal);
        String headerNoneB64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(ALG_NONE_HEADER.getBytes(StandardCharsets.UTF_8));
        return headerNoneB64 + "." + partes[1] + ".";
    }

    /**
     * Invierte exactamente 1 bit ({@code XOR 0x01}) en la firma {@code SHA256withRSA} de una orden
     * y la envía cifrada al Core mediante el Proxy.
     */
    private String simularFirmaAlterada(
            ClienteTransporteHibrido transporte, String token, String firmaOpcional) throws Exception {
        String monto = "19500.00";
        String beneficiario = "Beneficiario Pentest SA";
        String descripcion = "Prueba controlada 3C firma alterada 1 bit";
        String documento = "REF-PENTEST-3C";
        String cadenaCanonica = monto + "|" + beneficiario + "|" + descripcion + "|" + documento;

        String firmaBase64;
        if (!firmaOpcional.isEmpty()) {
            firmaBase64 = firmaOpcional;
        } else if (gestorLlaves.tieneLlaveCargada()) {
            firmaBase64 = gestorLlaves.firmarConLlaveActual(cadenaCanonica);
        } else {
            KeyPair temporal = CryptoRSAUtil.generarParLlaves();
            firmaBase64 = FirmaDigitalUtil.firmar(
                    cadenaCanonica.getBytes(StandardCharsets.UTF_8), temporal.getPrivate());
        }

        byte[] firmaBytes = Base64.getDecoder().decode(firmaBase64.trim());
        if (firmaBytes.length == 0) {
            throw new IllegalArgumentException("La firma Base64 está vacía.");
        }
        firmaBytes[0] ^= 0x01;
        String firmaAlterada = Base64.getEncoder().encodeToString(firmaBytes);

        Map<String, String> datos = new LinkedHashMap<>();
        datos.put("monto", monto);
        datos.put("beneficiario", beneficiario);
        datos.put("descripcion", descripcion);
        datos.put("documentoRespaldo", documento);

        RespuestaServidor resp = enviarConToken(
                transporte, Constantes.ACCION_CREAR_ORDEN, token, datos, firmaAlterada);
        return formatearRespuesta(
                ESCENARIO_3C,
                "Se invirtió 1 bit (XOR 0x01) en la firma SHA256withRSA de CREAR_ORDEN.\n"
                + "Esperado: 403_FIRMA_INVALIDA (si rol OPERADOR) o 403_ACCESO_DENEGADO.",
                resp);
    }

    /**
     * Intenta saltarse el Proxy hablando directo al Core (9090) sin sobre M2M HMAC.
     */
    public static String simularBypassProxySinHmac(String hostCore, int puertoCore) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(hostCore, puertoCore), TIMEOUT_DIRECTO_MS);
            socket.setSoTimeout(TIMEOUT_DIRECTO_MS);
            PrintWriter out = new PrintWriter(
                    new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true);
            BufferedReader in = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            out.println("{\"accion\":\"GET_PUBLIC_KEY\"}");
            out.flush();
            String respuesta = in.readLine();
            if (respuesta == null) {
                return "=== " + ESCENARIO_3D + " ===\n"
                        + "El Core cerró el socket inmediatamente (sin procesar tráfico directo).";
            }
            return "=== " + ESCENARIO_3D + " ===\n"
                    + "Trama enviada directo a " + hostCore + ":" + puertoCore + " sin SobreM2M HMAC.\n"
                    + "Respuesta cruda del Core:\n  " + respuesta + "\n"
                    + "Esperado: 401_HMAC_INVALIDO.";
        } catch (IOException ex) {
            return "=== " + ESCENARIO_3D + " ===\n"
                    + "Conexión rechazada/cerrada por " + hostCore + ":" + puertoCore
                    + ": " + ex.getClass().getSimpleName() + " — " + ex.getMessage();
        }
    }

    /**
     * Dispara una ráfaga controlada de peticiones al Proxy para comprobar activación de 429_RATE_LIMIT.
     */
    public static String simularRafagaRateLimit(String hostProxy, int puertoProxy) {
        int otrasRespuestas = 0;
        int bloqueadas429 = 0;
        int erroresRed = 0;
        int primeraBloqueada = -1;

        for (int i = 1; i <= TOTAL_RAFAGA_DOS; i++) {
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(hostProxy, puertoProxy), TIMEOUT_DIRECTO_MS);
                socket.setSoTimeout(TIMEOUT_DIRECTO_MS);
                PrintWriter out = new PrintWriter(
                        new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true);
                BufferedReader in = new BufferedReader(
                        new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                out.println("{\"accion\":\"PING_PENTEST_" + i + "\"}");
                out.flush();
                String resp = in.readLine();
                if (resp != null && resp.contains("429_RATE_LIMIT")) {
                    bloqueadas429++;
                    if (primeraBloqueada == -1) {
                        primeraBloqueada = i;
                    }
                } else {
                    otrasRespuestas++;
                }
            } catch (IOException ex) {
                erroresRed++;
            }
        }

        return "=== " + ESCENARIO_3E + " ===\n"
                + "Objetivo: " + hostProxy + ":" + puertoProxy + " (" + TOTAL_RAFAGA_DOS + " peticiones)\n"
                + "  Respuestas previas al bloqueo: " + otrasRespuestas + "\n"
                + "  Bloqueadas (429_RATE_LIMIT):   " + bloqueadas429 + "\n"
                + "  Primera petición bloqueada:    " + (primeraBloqueada == -1 ? "ninguna" : "#" + primeraBloqueada) + "\n"
                + "  Errores de red:                " + erroresRed + "\n"
                + "Nota: Espera 10 s antes de volver a usar el Cliente legítimo desde la misma IP.";
    }

    private static RespuestaServidor enviarConToken(
            ClienteTransporteHibrido transporte,
            String accion,
            String token,
            Map<String, String> datos,
            String firmaDigital) throws Exception {
        char[] tokenChars = token.toCharArray();
        try {
            return transporte.enviarCifrado(accion, tokenChars, datos, firmaDigital);
        } finally {
            Arrays.fill(tokenChars, '\0');
        }
    }

    private static String[] separarJwt(String token) {
        if (token == null || token.trim().isEmpty()) {
            throw new IllegalArgumentException("El token está vacío.");
        }
        String[] partes = token.trim().split("\\.", -1);
        if (partes.length != 3 || partes[0].isEmpty() || partes[1].isEmpty()) {
            throw new IllegalArgumentException("Formato JWT inválido: se esperan 3 segmentos separados por '.'.");
        }
        return partes;
    }

    private static String enmascararToken(String token) {
        if (token == null || token.length() < 24) {
            return "<token-enmascarado>";
        }
        return token.substring(0, 12) + "..." + token.substring(token.length() - 8);
    }

    private static String formatearRespuesta(String titulo, String detalle, RespuestaServidor resp) {
        if (resp == null) {
            return "=== " + titulo + " ===\n" + detalle + "\nSin respuesta del servidor.";
        }
        return "=== " + titulo + " ===\n"
                + detalle + "\n"
                + "Respuesta del servidor:\n"
                + "  exito:   " + resp.isExito() + "\n"
                + "  codigo:  " + resp.getCodigo() + "\n"
                + "  mensaje: " + resp.getMensaje();
    }

    private static String recortar(String valor, String defecto) {
        if (valor == null) {
            return defecto;
        }
        String limpio = valor.trim();
        return limpio.isEmpty() ? defecto : limpio;
    }
}
