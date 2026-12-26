/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/javafx/FXMLController.java to edit this template
 */
package securevault.cliente2.controlador;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Base64;
import java.util.List;
import javafx.beans.property.SimpleObjectProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;
import securevault.cliente2.modelo.OrdenResumenCliente;
import securevault.cliente2.modelo.RespuestaServidor;
import securevault.cliente2.seguridad.GestorLlavesLocal;
import securevault.cliente2.seguridad.SecretoSeguro;
import securevault.cliente2.seguridad.ServicioAuthCliente;
import securevault.cliente2.seguridad.ServicioOrdenesCliente;
import securevault.cliente2.seguridad.SesionCliente;
import securevault.cliente2.vista.TecladoVirtualPane;

/**
 * FXML Controller class
 *
 * @author endri
 */
public final class AutorizadorViewController {

    @FXML
    private Label lblSesion;
    @FXML
    private Button btnActualizar;
    @FXML
    private Button btnCerrarSesion;

    @FXML
    private TableView<OrdenResumenCliente> tblOrdenesPendientes;
    @FXML
    private TableColumn<OrdenResumenCliente, Long> colId;
    @FXML
    private TableColumn<OrdenResumenCliente, String> colSolicitante;
    @FXML
    private TableColumn<OrdenResumenCliente, String> colMonto;
    @FXML
    private TableColumn<OrdenResumenCliente, String> colBeneficiario;
    @FXML
    private TableColumn<OrdenResumenCliente, String> colFirma;

    @FXML
    private Label lblFirmaBadge;
    @FXML
    private Label lblResumenOrden;
    @FXML
    private Label lblBeneficiario;
    @FXML
    private TextArea txtDescripcion;
    @FXML
    private TextArea txtFirmaSolicitante;
    @FXML
    private Label lblDocumento;
    @FXML
    private Button btnGuardarDocumento;

    @FXML
    private TextField txtLlavePrivada;
    @FXML
    private Button btnCargarLlave;
    @FXML
    private Button btnRechazar;
    @FXML
    private Button btnAutorizar;
    @FXML
    private Label lblEstado;

    private final ObservableList<OrdenResumenCliente> datosTabla = FXCollections.observableArrayList();
    private final GestorLlavesLocal gestorLlaves = new GestorLlavesLocal();

    private ServicioAuthCliente servicioAuth;
    private ServicioOrdenesCliente servicioOrdenes;
    private SesionCliente sesion;
    private Runnable alCerrarSesion;
    private OrdenResumenCliente ordenSeleccionada;

    @FXML
    private void initialize() {
        colId.setCellValueFactory(c -> new SimpleObjectProperty<>(c.getValue().getIdOrden()));
        colSolicitante.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getUsernameSolicitante()));
        colMonto.setCellValueFactory(c -> new SimpleStringProperty("$" + c.getValue().getMonto()));
        colBeneficiario.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getBeneficiario()));
        colFirma.setCellValueFactory(c -> new SimpleStringProperty(
                c.getValue().isFirmaSolicitanteValida() ? "VÁLIDA" : "INVÁLIDA"));

        tblOrdenesPendientes.setItems(datosTabla);
        tblOrdenesPendientes.setPlaceholder(new Label("No hay órdenes pendientes de dictamen."));

        // Al hacer clic en una fila de la tabla, mostramos su detalle y verificación de firma
        tblOrdenesPendientes.getSelectionModel().selectedItemProperty().addListener(
                (obs, vieja, nueva) -> mostrarDetalleOrden(nueva));
    }

    /**
     * Inyecta los servicios y la sesión activa justo después de cargar
     * AutorizadorView.fxml.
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
        handleActualizar();
    }

    @FXML
    private void handleActualizar() {
        lblEstado.setStyle("-fx-text-fill: #2c3e50;");
        lblEstado.setText("Consultando órdenes pendientes...");
        Task<List<OrdenResumenCliente>> tarea = new Task<List<OrdenResumenCliente>>() {
            @Override
            protected List<OrdenResumenCliente> call() throws Exception {
                return servicioOrdenes.listarOrdenes(sesion);
            }
        };
        tarea.setOnSucceeded(e -> {
            datosTabla.setAll(tarea.getValue());
            mostrarDetalleOrden(null);
            lblEstado.setText("Órdenes pendientes cargadas: " + datosTabla.size());
        });
        tarea.setOnFailed(e -> {
            Throwable ex = tarea.getException();
            lblEstado.setStyle("-fx-text-fill: #c0392b; -fx-font-weight: bold;");
            lblEstado.setText("Error al cargar pendientes: " + (ex != null ? ex.getMessage() : ""));
        });
        ejecutarEnFondo(tarea);
    }

    @FXML
    private void handleCargarLlave() {
        FileChooser fc = new FileChooser();
        fc.setTitle("Seleccionar llave privada del Autorizador (.key)");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("Llaves privadas (*.key)", "*.key"));
        File archivo = fc.showOpenDialog(obtenerVentana());
        if (archivo != null) {
            try {
                gestorLlaves.establecerArchivoLlave(archivo);
                txtLlavePrivada.setText(archivo.getAbsolutePath());
                actualizarEstadoBotones();
            } catch (IllegalArgumentException ex) {
                mostrarAlerta(Alert.AlertType.ERROR, "Llave no válida", ex.getMessage());
            }
        }
    }

    @FXML
    private void handleGuardarDocumento() {
        if (ordenSeleccionada == null || ordenSeleccionada.getDocumentoRespaldo() == null) {
            return;
        }
        String doc = ordenSeleccionada.getDocumentoRespaldo();
        // Si es un archivo adjunto codificado como "ARCHIVO:nombre.pdf:BASE64..."
        if (doc.startsWith("ARCHIVO:")) {
            String[] partes = doc.split(":", 3);
            if (partes.length == 3) {
                FileChooser fc = new FileChooser();
                fc.setTitle("Guardar documento de respaldo");
                fc.setInitialFileName(sanitizarNombreGuardado(partes[1]));
                File destino = fc.showSaveDialog(obtenerVentana());
                if (destino != null) {
                    try {
                        byte[] bytes = Base64.getDecoder().decode(partes[2]);
                        Files.write(destino.toPath(), bytes);
                        mostrarAlerta(Alert.AlertType.INFORMATION, "Documento guardado",
                                "Archivo decodificado y guardado en:\n" + destino.getAbsolutePath());
                    } catch (IOException | IllegalArgumentException ex) {
                        mostrarAlerta(Alert.AlertType.ERROR, "Error al decodificar", ex.getMessage());
                    }
                }
                return;
            }
        }
        // Si es referencia de texto simple
        mostrarAlerta(Alert.AlertType.INFORMATION, "Referencia de respaldo", doc);
    }

    @FXML
    private void handleAutorizar() {
        iniciarResolucionConMfa("AUTORIZADA");
    }

    @FXML
    private void handleRechazar() {
        iniciarResolucionConMfa("RECHAZADA");
    }

    @FXML
    private void handleCerrarSesion() {
        gestorLlaves.limpiarSeleccion();
        btnCerrarSesion.setDisable(true);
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
        ejecutarEnFondo(tarea);
    }

    /**
     * Abre un diálogo modal con el Teclado Virtual anti-keylogger para capturar
     * el PIN MFA en SecretoSeguro y enviar el dictamen firmado (AUTORIZADA /
     * RECHAZADA) al Core.
     */
    private void iniciarResolucionConMfa(final String estadoDecision) {
        if (ordenSeleccionada == null || !gestorLlaves.tieneLlaveCargada()) {
            mostrarAlerta(Alert.AlertType.WARNING, "Datos incompletos",
                    "Selecciona una orden pendiente y carga tu llave privada (.key) primero.");
            return;
        }

        final SecretoSeguro[] pinCapturado = new SecretoSeguro[1];

        Stage dialogo = new Stage();
        dialogo.initModality(Modality.APPLICATION_MODAL);
        dialogo.initOwner(obtenerVentana());
        dialogo.setTitle("Confirmación MFA — " + estadoDecision + " Orden #" + ordenSeleccionada.getIdOrden());

        Label lblAviso = new Label("Ingresa tu PIN MFA de 6 dígitos usando el Teclado Virtual\n"
                + "para firmar la orden #" + ordenSeleccionada.getIdOrden() + " como " + estadoDecision + ":");
        lblAviso.setWrapText(true);

        Button btnConfirmar = new Button("Confirmar y Firmar (" + estadoDecision + ")");
        btnConfirmar.setDisable(true);
        btnConfirmar.setStyle("-fx-background-color: "
                + ("AUTORIZADA".equals(estadoDecision) ? "#1e8449" : "#c0392b")
                + "; -fx-text-fill: white; -fx-font-weight: bold;");

        Button btnCancelar = new Button("Cancelar");
        btnCancelar.setOnAction(e -> dialogo.close());

        final TecladoVirtualPane[] tecladoRef = new TecladoVirtualPane[1];
        tecladoRef[0] = new TecladoVirtualPane(() -> {
            if (tecladoRef[0] != null) {
                btnConfirmar.setDisable(!tecladoRef[0].estaListoParaEnviar());
            }
        });

        btnConfirmar.setOnAction(e -> {
            pinCapturado[0] = tecladoRef[0].consumirComoSecretoSeguro();
            dialogo.close();
        });

        HBox botones = new HBox(10, btnCancelar, btnConfirmar);
        botones.setAlignment(Pos.CENTER);

        VBox contenido = new VBox(12, lblAviso, tecladoRef[0], botones);
        contenido.setPadding(new Insets(18));
        contenido.setAlignment(Pos.CENTER);

        dialogo.setScene(new Scene(contenido, 390, 370));
        dialogo.showAndWait();

        // Si el usuario canceló el diálogo, no enviamos nada
        if (pinCapturado[0] == null) {
            return;
        }

        enviarResolucionAlCore(ordenSeleccionada, estadoDecision, pinCapturado[0]);
    }

    private void enviarResolucionAlCore(
            final OrdenResumenCliente orden,
            final String estadoDecision,
            final SecretoSeguro secretoPin) {
        btnAutorizar.setDisable(true);
        btnRechazar.setDisable(true);
        lblEstado.setStyle("-fx-text-fill: #2c3e50;");
        lblEstado.setText("Firmando dictamen con SHA256withRSA y enviando al Core...");

        Task<RespuestaServidor> tarea = new Task<RespuestaServidor>() {
            @Override
            protected RespuestaServidor call() throws Exception {
                try {
                    return servicioOrdenes.resolverOrdenFirmada(
                            sesion, gestorLlaves, orden, estadoDecision, secretoPin);
                } finally {
                    secretoPin.close();
                }
            }
        };

        tarea.setOnSucceeded(e -> {
            RespuestaServidor resp = tarea.getValue();
            if (resp != null && resp.isExito()) {
                lblEstado.setStyle("-fx-text-fill: #1e8449; -fx-font-weight: bold;");
                lblEstado.setText(resp.getMensaje());
                mostrarAlerta(Alert.AlertType.INFORMATION, "Dictamen registrado", resp.getMensaje());
                handleActualizar();
            } else {
                String detalle = resp != null
                        ? "[" + resp.getCodigo() + "] " + resp.getMensaje()
                        : "Sin respuesta del Core.";
                lblEstado.setStyle("-fx-text-fill: #c0392b; -fx-font-weight: bold;");
                lblEstado.setText(detalle);
                mostrarAlerta(Alert.AlertType.ERROR, "Operación rechazada", detalle);
                actualizarEstadoBotones();
            }
        });

        tarea.setOnFailed(e -> {
            Throwable ex = tarea.getException();
            String msg = ex != null && ex.getMessage() != null ? ex.getMessage() : "Error inesperado.";
            lblEstado.setStyle("-fx-text-fill: #c0392b; -fx-font-weight: bold;");
            lblEstado.setText(msg);
            mostrarAlerta(Alert.AlertType.ERROR, "Error de comunicación", msg);
            actualizarEstadoBotones();
        });

        ejecutarEnFondo(tarea);
    }

    private void mostrarDetalleOrden(OrdenResumenCliente orden) {
        this.ordenSeleccionada = orden;
        if (orden == null) {
            lblFirmaBadge.setStyle("-fx-padding: 8 12 8 12; -fx-background-color: #e5e8e8; -fx-font-weight: bold;");
            lblFirmaBadge.setText("Selecciona una orden pendiente para revisar su firma SHA256withRSA.");
            lblResumenOrden.setText("ID: — | Solicitante: — | Monto: —");
            lblBeneficiario.setText("Beneficiario: —");
            txtDescripcion.clear();
            txtFirmaSolicitante.clear();
            lblDocumento.setText("Documento de respaldo: —");
            btnGuardarDocumento.setDisable(true);
            actualizarEstadoBotones();
            return;
        }

        if (orden.isFirmaSolicitanteValida()) {
            lblFirmaBadge.setStyle("-fx-padding: 8 12 8 12; -fx-background-color: #d4efdf; -fx-text-fill: #145a32; -fx-font-weight: bold;");
            lblFirmaBadge.setText("FIRMA DEL SOLICITANTE VÁLIDA (SHA256withRSA verificada por el Core)");
        } else {
            lblFirmaBadge.setStyle("-fx-padding: 8 12 8 12; -fx-background-color: #fadbd8; -fx-text-fill: #78281f; -fx-font-weight: bold;");
            lblFirmaBadge.setText("ALERTA: FIRMA DEL SOLICITANTE INVÁLIDA (posible alteración de integridad)");
        }

        lblResumenOrden.setText("ID: #" + orden.getIdOrden()
                + " | Solicitante: " + orden.getUsernameSolicitante()
                + " | Monto: $" + orden.getMonto());
        lblBeneficiario.setText("Beneficiario: " + orden.getBeneficiario());
        txtDescripcion.setText(orden.getDescripcion());
        txtFirmaSolicitante.setText(orden.getFirmaSolicitante());

        String doc = orden.getDocumentoRespaldo();
        if (doc != null && doc.startsWith("ARCHIVO:")) {
            String[] partes = doc.split(":", 3);
            lblDocumento.setText("Archivo adjunto: " + (partes.length >= 2 ? partes[1] : "documento"));
        } else {
            lblDocumento.setText("Referencia de respaldo: " + doc);
        }
        btnGuardarDocumento.setDisable(false);
        actualizarEstadoBotones();
    }

    private void actualizarEstadoBotones() {
        boolean habilitado = ordenSeleccionada != null && gestorLlaves.tieneLlaveCargada();
        btnAutorizar.setDisable(!habilitado);
        btnRechazar.setDisable(!habilitado);
    }

    private Window obtenerVentana() {
        return tblOrdenesPendientes.getScene() != null ? tblOrdenesPendientes.getScene().getWindow() : null;
    }

    private static String sanitizarNombreGuardado(String raw) {
        String base = raw == null ? "respaldo" : raw.replace('\\', '_').replace('/', '_');
        base = base.replaceAll("[<>:\"|?*\\x00-\\x1F]", "_").trim();
        while (base.contains("..")) {
            base = base.replace("..", ".");
        }
        return base.isEmpty() || ".".equals(base) ? "respaldo" : base;
    }

    private static void mostrarAlerta(Alert.AlertType tipo, String titulo, String mensaje) {
        Alert alerta = new Alert(tipo);
        alerta.setTitle(titulo);
        alerta.setHeaderText(null);
        alerta.setContentText(mensaje);
        alerta.showAndWait();
    }

    private static void ejecutarEnFondo(Task<?> tarea) {
        Thread h = new Thread(tarea, "sv-autorizador-worker");
        h.setDaemon(true);
        h.start();
    }

}
