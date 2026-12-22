package securevault.cliente2.controlador;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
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
import javafx.scene.control.TableRow;
import javafx.scene.control.TableView;
import securevault.cliente2.modelo.EventoBitacoraCliente;
import securevault.cliente2.modelo.ResultadoAuditoriaCliente;
import securevault.cliente2.seguridad.ServicioAuthCliente;
import securevault.cliente2.seguridad.ServicioBitacoraCliente;
import securevault.cliente2.seguridad.SesionCliente;

/**
 * Controlador FXML del Panel de Auditor (AuditorView.fxml).
 * Aislamiento visual: solo consulta bitácora y ejecuta auditoría SHA-256 (sin edición ni órdenes).
 */
public final class AuditorViewController {

    @FXML private Label lblSesion;
    @FXML private Button btnActualizar;
    @FXML private Button btnAuditar;
    @FXML private Button btnCerrarSesion;
    @FXML private Label lblBannerAuditoria;
    @FXML private TableView<EventoBitacoraCliente> tblBitacora;
    @FXML private TableColumn<EventoBitacoraCliente, Long> colId;
    @FXML private TableColumn<EventoBitacoraCliente, String> colFecha;
    @FXML private TableColumn<EventoBitacoraCliente, String> colUsuario;
    @FXML private TableColumn<EventoBitacoraCliente, String> colAccion;
    @FXML private TableColumn<EventoBitacoraCliente, String> colDetalle;
    @FXML private TableColumn<EventoBitacoraCliente, String> colHashAnterior;
    @FXML private TableColumn<EventoBitacoraCliente, String> colHashActual;
    @FXML private Label lblEstado;

    private final ObservableList<EventoBitacoraCliente> datosTabla = FXCollections.observableArrayList();
    // Guarda los IDs que fallaron la verificación SHA-256 para pintarlos de rojo en la tabla
    private final Set<Long> idsComprometidos = new HashSet<>();

    private ServicioAuthCliente servicioAuth;
    private ServicioBitacoraCliente servicioBitacora;
    private SesionCliente sesion;
    private Runnable alCerrarSesion;

    @FXML
    private void initialize() {
        colId.setCellValueFactory(c -> new SimpleObjectProperty<>(c.getValue().getIdEvento()));
        colFecha.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getFechaHora()));
        colUsuario.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getUsuario()));
        colAccion.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getAccion()));
        colDetalle.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getDetalle()));
        colHashAnterior.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getHashAnterior()));
        colHashActual.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getHashActual()));

        tblBitacora.setItems(datosTabla);
        tblBitacora.setPlaceholder(new Label("No hay registros en la bitácora de seguridad."));

        // Pinta de rojo suave cualquier fila cuyo ID aparezca comprometido en la auditoría SHA-256
        tblBitacora.setRowFactory(tv -> new TableRow<EventoBitacoraCliente>() {
            @Override
            protected void updateItem(EventoBitacoraCliente item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setStyle("");
                } else if (idsComprometidos.contains(item.getIdEvento())) {
                    setStyle("-fx-background-color: #fadbd8; -fx-font-weight: bold;");
                } else {
                    setStyle("");
                }
            }
        });
    }

    public void inicializarSesion(
            ServicioAuthCliente servicioAuth,
            ServicioBitacoraCliente servicioBitacora,
            SesionCliente sesion,
            Runnable alCerrarSesion) {
        this.servicioAuth = servicioAuth;
        this.servicioBitacora = servicioBitacora;
        this.sesion = sesion;
        this.alCerrarSesion = alCerrarSesion;

        lblSesion.setText("Usuario: " + sesion.getUsername() + " | Rol: " + sesion.getRol());
        handleActualizar();
    }

    @FXML
    private void handleActualizar() {
        lblEstado.setText("Consultando bitacora_seguridad en el Core...");
        Task<List<EventoBitacoraCliente>> tarea = new Task<List<EventoBitacoraCliente>>() {
            @Override
            protected List<EventoBitacoraCliente> call() throws Exception {
                return servicioBitacora.consultarBitacora(sesion);
            }
        };
        tarea.setOnSucceeded(e -> {
            datosTabla.setAll(tarea.getValue());
            tblBitacora.refresh();
            lblEstado.setText("Registros cargados: " + datosTabla.size());
        });
        tarea.setOnFailed(e -> {
            Throwable ex = tarea.getException();
            lblEstado.setText("Error al consultar bitácora: " + (ex != null ? ex.getMessage() : ""));
        });
        ejecutarEnFondo(tarea);
    }

    @FXML
    private void handleAuditar() {
        btnAuditar.setDisable(true);
        lblEstado.setText("Recalculando cadena SHA-256 registro por registro en el Core...");

        Task<ResultadoAuditoriaCliente> tarea = new Task<ResultadoAuditoriaCliente>() {
            @Override
            protected ResultadoAuditoriaCliente call() throws Exception {
                return servicioBitacora.auditarBitacora(sesion);
            }
        };

        tarea.setOnSucceeded(e -> {
            btnAuditar.setDisable(false);
            ResultadoAuditoriaCliente res = tarea.getValue();
            idsComprometidos.clear();

            if (res.isCadenaIntegra()) {
                lblBannerAuditoria.setStyle(
                        "-fx-padding: 12 16 12 16; -fx-background-color: #d4efdf; "
                        + "-fx-text-fill: #145a32; -fx-font-size: 13px; -fx-font-weight: bold;");
                lblBannerAuditoria.setText("CADENA ÍNTEGRA: " + res.getTotalRegistros()
                        + " registros verificados sin alteraciones.");
                lblEstado.setText("Auditoría SHA-256 completada sin incidencias.");
                handleActualizar();
            } else {
                idsComprometidos.addAll(res.getIdsComprometidos());
                tblBitacora.refresh();

                String textoAlerta = "ALERTA DE TAMPERING DETECTADA: Ruptura de cadena SHA-256 en el registro ID #"
                        + res.getIdPrimerRegistroAlterado()
                        + "\nHash esperado  : " + res.getHashEsperado()
                        + "\nHash encontrado: " + res.getHashEncontrado();

                lblBannerAuditoria.setStyle(
                        "-fx-padding: 12 16 12 16; -fx-background-color: #fadbd8; "
                        + "-fx-text-fill: #78281f; -fx-font-size: 13px; -fx-font-weight: bold;");
                lblBannerAuditoria.setText(textoAlerta);
                lblEstado.setText("¡Integridad comprometida! Filas afectadas resaltadas en rojo: "
                        + res.getIdsComprometidos());

                Alert alerta = new Alert(Alert.AlertType.ERROR);
                alerta.setTitle("ALERTA FORENSE — TAMPERING DETECTADO");
                alerta.setHeaderText("Se detectó una alteración directa en bitacora_seguridad");
                alerta.setContentText(textoAlerta);
                alerta.showAndWait();
            }
        });

        tarea.setOnFailed(e -> {
            btnAuditar.setDisable(false);
            Throwable ex = tarea.getException();
            lblEstado.setText("Error al ejecutar auditoría: " + (ex != null ? ex.getMessage() : ""));
        });

        ejecutarEnFondo(tarea);
    }

    @FXML
    private void handleCerrarSesion() {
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

    private static void ejecutarEnFondo(Task<?> tarea) {
        Thread h = new Thread(tarea, "sv-auditor-worker");
        h.setDaemon(true);
        h.start();
    }
}