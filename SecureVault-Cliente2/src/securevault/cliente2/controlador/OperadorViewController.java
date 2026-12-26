package securevault.cliente2.controlador;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import javafx.beans.property.SimpleObjectProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import securevault.cliente2.modelo.OrdenResumenCliente;
import securevault.cliente2.modelo.RespuestaServidor;
import securevault.cliente2.seguridad.GestorLlavesLocal;
import securevault.cliente2.seguridad.ServicioAuthCliente;
import securevault.cliente2.seguridad.ServicioOrdenesCliente;
import securevault.cliente2.seguridad.SesionCliente;

/**
 * Controlador FXML exclusivo del rol OPERADOR (OperadorView.fxml).
 *
 * Funciones permitidas (Principio de Menor Privilegio y Segregación de Funciones):
 * - Cargar su archivo local de llave privada (.key) usando GestorLlavesLocal (Read-Once).
 * - Llenar una orden financiera crítica, firmarla con SHA256withRSA y enviarla cifrada.
 * - Consultar el estado de sus propias órdenes (PENDIENTE / AUTORIZADA / RECHAZADA).
 * - Cerrar sesión (LOGOUT revocando el token en MySQL).
 * PROHIBIDO: No incluye controles para aprobar ni rechazar órdenes.
 */
public final class OperadorViewController {

    // Límite seguro para documento adjunto (32 KB crudos -> ~44 KB en Base64, bajo el límite del Proxy)
    private static final long MAX_BYTES_ADJUNTO = 32L * 1024L;
    private static final byte[] MAGIC_PDF = {0x25, 0x50, 0x44, 0x46, 0x2D}; // %PDF-
    private static final byte[] MAGIC_PNG = {(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    private static final byte[] MAGIC_JPG = {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF};

    @FXML
    private Label lblSesion;
    @FXML
    private Button btnCerrarSesion;

    @FXML
    private Button btnCargarLlave;
    @FXML
    private Label lblRutaLlave;

    @FXML
    private TextField txtMonto;
    @FXML
    private TextField txtBeneficiario;
    @FXML
    private TextArea txtDescripcion;
    @FXML
    private TextField txtReferenciaDoc;
    @FXML
    private Button btnAdjuntar;
    @FXML
    private Button btnQuitarAdjunto;
    @FXML
    private Label lblAdjunto;

    @FXML
    private Button btnFirmarYEnviar;
    @FXML
    private Label lblEstado;

    @FXML
    private Button btnActualizar;
    @FXML
    private TableView<OrdenResumenCliente> tablaOrdenes;
    @FXML
    private TableColumn<OrdenResumenCliente, Long> colId;
    @FXML
    private TableColumn<OrdenResumenCliente, String> colMonto;
    @FXML
    private TableColumn<OrdenResumenCliente, String> colBeneficiario;
    @FXML
    private TableColumn<OrdenResumenCliente, String> colDescripcion;
    @FXML
    private TableColumn<OrdenResumenCliente, String> colEstado;
    @FXML
    private TableColumn<OrdenResumenCliente, String> colFecha;

    // Lista observable enlazada a la TableView
    private final ObservableList<OrdenResumenCliente> datosTabla = FXCollections.observableArrayList();
    // Solo guarda la ruta del archivo .key (nunca deja los bytes de la llave privada fijos en RAM)
    private final GestorLlavesLocal gestorLlaves = new GestorLlavesLocal();

    private ServicioAuthCliente servicioAuth;
    private ServicioOrdenesCliente servicioOrdenes;
    private SesionCliente sesion;
    private Runnable alCerrarSesion;
    private String adjuntoBase64;

    /**
     * Método llamado automáticamente por JavaFX al cargar OperadorView.fxml.
     * Enlaza cada columna de la TableView con los campos de OrdenResumenCliente.
     */
    @FXML
    private void initialize() {
        colId.setCellValueFactory(c -> new SimpleObjectProperty<>(c.getValue().getIdOrden()));
        colMonto.setCellValueFactory(c -> new SimpleStringProperty("$" + c.getValue().getMonto()));
        colBeneficiario.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getBeneficiario()));
        colDescripcion.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getDescripcion()));
        colEstado.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getEstado()));
        colFecha.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getFechaCreacion()));

        tablaOrdenes.setItems(datosTabla);
        tablaOrdenes.setPlaceholder(new Label("Aún no has registrado ninguna orden."));
    }

    /**
     * Inyecta los servicios de red y la sesión autenticada del Operador, actualiza
     * el encabezado y carga de inmediato sus órdenes desde el Core.
     */
    public void inicializarSesion(
            ServicioAuthCliente servicioAuth,
            ServicioOrdenesCliente servicioOrdenes,
            SesionCliente sesion,
            Runnable alCerrarSesion) {
        this.servicioAuth = servicioAuth;
        this.servicioOrdenes = servicioOrdenes;
        this.sesion = sesion;
        this.alCerrarSesion = alCerrarSesion;

        lblSesion.setText("Usuario: " + sesion.getUsername() + " | Rol: " + sesion.getRol());
        cargarMisOrdenes();
    }

    /**
     * Abre el explorador de archivos para elegir la llave privada RSA (.key) del Operador.
     * Solo memoriza la ruta del archivo; los bytes secretos se leen y borran al momento de firmar.
     */
    @FXML
    private void handleSeleccionarLlavePrivada() {
        FileChooser fc = new FileChooser();
        fc.setTitle("Seleccionar llave privada del Operador (.key)");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("Archivos de llave (*.key)", "*.key"));
        Window ventana = btnCargarLlave.getScene() != null ? btnCargarLlave.getScene().getWindow() : null;
        File archivo = fc.showOpenDialog(ventana);
        if (archivo != null) {
            try {
                gestorLlaves.establecerArchivoLlave(archivo);
                lblRutaLlave.setStyle("-fx-text-fill: #1e8449; -fx-font-weight: bold;");
                String carpetaPadre = archivo.getParentFile() != null ? archivo.getParentFile().getName() : "";
                lblRutaLlave.setText("Llave cargada: " + archivo.getName() + " (" + carpetaPadre + ")");
            } catch (IllegalArgumentException ex) {
                mostrarAlerta(Alert.AlertType.ERROR, "Llave no válida", ex.getMessage());
            }
        }
    }

    /**
     * Permite adjuntar un documento de respaldo pequeño (máximo 32 KB) codificado en Base64.
     * Validar el tamaño evita saturar el firewall anti-DoS del Proxy.
     */
    @FXML
    private void handleSeleccionarDocumentoRespaldo() {
        FileChooser fc = new FileChooser();
        fc.setTitle("Adjuntar documento de respaldo (máximo 32 KB)");
        fc.getExtensionFilters().add(
                new FileChooser.ExtensionFilter("Documentos permitidos (*.pdf, *.png, *.jpg, *.jpeg, *.txt)",
                        "*.pdf", "*.png", "*.jpg", "*.jpeg", "*.txt"));
        Window ventana = btnAdjuntar.getScene() != null ? btnAdjuntar.getScene().getWindow() : null;
        File archivo = fc.showOpenDialog(ventana);
        if (archivo == null) {
            return;
        }
        if (archivo.length() == 0 || archivo.length() > MAX_BYTES_ADJUNTO) {
            mostrarAlerta(Alert.AlertType.WARNING, "Archivo fuera de límite",
                    "El documento debe pesar entre 1 byte y 32 KB (peso actual: " + archivo.length() + " bytes).");
            return;
        }
        String nombreSeguro = sanitizarNombreArchivo(archivo.getName());
        String ext = obtenerExtension(nombreSeguro);
        if (ext == null) {
            mostrarAlerta(Alert.AlertType.WARNING, "Extensión no permitida",
                    "Solo se permiten archivos .pdf, .png, .jpg, .jpeg o .txt.");
            return;
        }
        byte[] bytes = null;
        try {
            bytes = Files.readAllBytes(archivo.toPath());
            if (!validarMagicBytes(ext, bytes)) {
                mostrarAlerta(Alert.AlertType.WARNING, "Contenido inválido",
                        "El encabezado real (Magic Bytes) del archivo no corresponde a ." + ext + ".");
                return;
            }
            String b64 = Base64.getEncoder().encodeToString(bytes);
            adjuntoBase64 = "ARCHIVO:" + nombreSeguro + ":" + b64;
            lblAdjunto.setText("Adjunto listo: " + nombreSeguro + " (" + archivo.length() + " bytes)");
        } catch (IOException ex) {
            mostrarAlerta(Alert.AlertType.ERROR, "Error al leer archivo", ex.getMessage());
        } finally {
            if (bytes != null) {
                Arrays.fill(bytes, (byte) 0);
            }
        }
    }

    /**
     * Quita el archivo adjunto seleccionado para usar en su lugar la referencia de texto.
     */
    @FXML
    private void handleQuitarAdjunto() {
        adjuntoBase64 = null;
        lblAdjunto.setText("Sin archivo adjunto (opcional si escribes referencia)");
    }

    /**
     * Firma la orden con SHA256withRSA (usando la llave privada local) y la envía cifrada
     * al Core mediante ClienteTransporteHibrido. Si la llave no pertenece al Operador, el Core
     * rechazará la orden por No Repudio (403_FIRMA_INVALIDA).
     */
    @FXML
    private void handleFirmarYEnviarOrden() {
        if (!gestorLlaves.tieneLlaveCargada()) {
            mostrarAlerta(Alert.AlertType.WARNING, "Falta llave privada",
                    "Primero selecciona tu archivo de llave privada (.key) para poder firmar la orden.");
            return;
        }

        String monto = txtMonto.getText();
        String beneficiario = txtBeneficiario.getText();
        // Quitamos saltos de línea del TextArea para cumplir la Primitiva de Dominio DescripcionOrden
        String descripcion = txtDescripcion.getText() == null
                ? "" : txtDescripcion.getText().replace('\n', ' ').replace('\r', ' ');
        String documento = (adjuntoBase64 != null) ? adjuntoBase64 : txtReferenciaDoc.getText();

        btnFirmarYEnviar.setDisable(true);
        lblEstado.setStyle("-fx-text-fill: #2c3e50;");
        lblEstado.setText("Firmando con SHA256withRSA y enviando orden cifrada...");

        Task<RespuestaServidor> tarea = new Task<RespuestaServidor>() {
            @Override
            protected RespuestaServidor call() throws Exception {
                return servicioOrdenes.crearOrdenFirmada(
                        sesion, gestorLlaves, monto, beneficiario, descripcion, documento);
            }
        };

        tarea.setOnSucceeded(e -> {
            btnFirmarYEnviar.setDisable(false);
            RespuestaServidor resp = tarea.getValue();
            if (resp != null && resp.isExito()) {
                lblEstado.setStyle("-fx-text-fill: #1e8449; -fx-font-weight: bold;");
                lblEstado.setText("¡Orden firmada, verificada y guardada cifrada en MySQL!");
                limpiarFormulario();
                cargarMisOrdenes();
                mostrarAlerta(Alert.AlertType.INFORMATION, "Orden registrada", resp.getMensaje());
            } else {
                String detalle = (resp != null)
                        ? "[" + resp.getCodigo() + "] " + resp.getMensaje()
                        : "Sin respuesta del servidor.";
                lblEstado.setStyle("-fx-text-fill: #c0392b; -fx-font-weight: bold;");
                lblEstado.setText(detalle);
                mostrarAlerta(Alert.AlertType.ERROR, "Orden rechazada por el Core", detalle);
            }
        });

        tarea.setOnFailed(e -> {
            btnFirmarYEnviar.setDisable(false);
            Throwable ex = tarea.getException();
            String msg = ex != null && ex.getMessage() != null ? ex.getMessage() : "Error inesperado.";
            lblEstado.setStyle("-fx-text-fill: #c0392b; -fx-font-weight: bold;");
            lblEstado.setText(msg);
            mostrarAlerta(Alert.AlertType.ERROR, "No se pudo enviar la orden", msg);
        });

        Thread hilo = new Thread(tarea, "sv-crear-orden");
        hilo.setDaemon(true);
        hilo.start();
    }

    /**
     * Acción del botón "Actualizar" para refrescar la tabla de órdenes del Operador.
     */
    @FXML
    private void handleActualizarOrdenes() {
        cargarMisOrdenes();
    }

    /**
     * Solicita al Core la lista de órdenes creadas por este Operador (acción LISTAR_ORDENES).
     */
    private void cargarMisOrdenes() {
        Task<List<OrdenResumenCliente>> tarea = new Task<List<OrdenResumenCliente>>() {
            @Override
            protected List<OrdenResumenCliente> call() throws Exception {
                return servicioOrdenes.listarOrdenes(sesion);
            }
        };
        tarea.setOnSucceeded(e -> datosTabla.setAll(tarea.getValue()));
        tarea.setOnFailed(e -> {
            Throwable ex = tarea.getException();
            lblEstado.setStyle("-fx-text-fill: #c0392b;");
            lblEstado.setText("Error al cargar órdenes: " + (ex != null ? ex.getMessage() : ""));
        });
        Thread hilo = new Thread(tarea, "sv-listar-ordenes");
        hilo.setDaemon(true);
        hilo.start();
    }

    /**
     * Cierra sesión ordenando al Core revocar el token en tokens_revocados,
     * limpia la ruta de la llave local y regresa a LoginView.fxml.
     */
    @FXML
    private void handleCerrarSesion() {
        gestorLlaves.limpiarSeleccion();
        Task<Void> tarea = new Task<Void>() {
            @Override
            protected Void call() throws Exception {
                servicioAuth.logout(sesion);
                return null;
            }
        };
        tarea.setOnSucceeded(e -> alCerrarSesion.run());
        tarea.setOnFailed(e -> {
            sesion.cerrar();
            alCerrarSesion.run();
        });
        Thread hilo = new Thread(tarea, "sv-operador-logout");
        hilo.setDaemon(true);
        hilo.start();
    }

    /**
     * Limpia los campos del formulario después de registrar una orden con éxito.
     */
    private void limpiarFormulario() {
        txtMonto.clear();
        txtBeneficiario.clear();
        txtDescripcion.clear();
        txtReferenciaDoc.clear();
        adjuntoBase64 = null;
        lblAdjunto.setText("Sin archivo adjunto (opcional si escribes referencia)");
    }

    private static String sanitizarNombreArchivo(String raw) {
        String limpio = raw.replace('\\', '_').replace('/', '_').replace(':', '_').replace('|', '_').trim();
        while (limpio.contains("..")) {
            limpio = limpio.replace("..", ".");
        }
        return limpio;
    }

    private static String obtenerExtension(String nombre) {
        int punto = nombre.lastIndexOf('.');
        if (punto <= 0 || punto == nombre.length() - 1) {
            return null;
        }
        String ext = nombre.substring(punto + 1).toLowerCase(Locale.ROOT);
        if ("pdf".equals(ext) || "png".equals(ext) || "jpg".equals(ext)
                || "jpeg".equals(ext) || "txt".equals(ext)) {
            return ext;
        }
        return null;
    }

    private static boolean validarMagicBytes(String ext, byte[] bytes) {
        if ("pdf".equals(ext)) {
            return coincidePrefijo(bytes, MAGIC_PDF);
        }
        if ("png".equals(ext)) {
            return coincidePrefijo(bytes, MAGIC_PNG);
        }
        if ("jpg".equals(ext) || "jpeg".equals(ext)) {
            return coincidePrefijo(bytes, MAGIC_JPG);
        }
        if ("txt".equals(ext)) {
            for (byte b : bytes) {
                if (b == 0) {
                    return false;
                }
            }
            try {
                StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(bytes));
                return true;
            } catch (CharacterCodingException ex) {
                return false;
            }
        }
        return false;
    }

    private static boolean coincidePrefijo(byte[] datos, byte[] prefijo) {
        if (datos.length < prefijo.length) {
            return false;
        }
        for (int i = 0; i < prefijo.length; i++) {
            if (datos[i] != prefijo[i]) {
                return false;
            }
        }
        return true;
    }

    /**
     * Muestra un cuadro de diálogo JavaFX limpio al usuario.
     */
    private static void mostrarAlerta(Alert.AlertType tipo, String titulo, String mensaje) {
        Alert alerta = new Alert(tipo);
        alerta.setTitle(titulo);
        alerta.setHeaderText(null);
        alerta.setContentText(mensaje);
        alerta.showAndWait();
    }
}
