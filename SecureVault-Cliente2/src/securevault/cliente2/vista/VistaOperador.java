/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.cliente2.vista;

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
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.Separator;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import securevault.cliente2.modelo.OrdenResumenCliente;
import securevault.cliente2.modelo.RespuestaServidor;
import securevault.cliente2.seguridad.GestorLlavesLocal;
import securevault.cliente2.seguridad.ServicioAuthCliente;
import securevault.cliente2.seguridad.ServicioOrdenesCliente;
import securevault.cliente2.seguridad.SesionCliente;

/**
 * Vista JavaFX exclusiva del rol OPERADOR (Día 5).
 * Permite cargar su llave privada (.key), firmar y enviar órdenes críticas (CREAR_ORDEN),
 * consultar el estado de sus solicitudes (LISTAR_ORDENES) y cerrar sesión (LOGOUT).
 * Por Segregación de Funciones, NO contiene botones para aprobar ni rechazar órdenes.
 */

/**
 *
 * @author endri
 */
public final class VistaOperador extends BorderPane {

    // Límite seguro para documento adjunto (32 KB crudos -> ~44 KB en Base64)
    private static final long MAX_BYTES_ADJUNTO = 32L * 1024L;

    private final ServicioAuthCliente servicioAuth;
    private final ServicioOrdenesCliente servicioOrdenes;
    private final SesionCliente sesion;
    private final Runnable alCerrarSesion;

    // Solo recuerda la ruta File del .key seleccionado (cero bytes secretos fijos en RAM)
    private final GestorLlavesLocal gestorLlaves = new GestorLlavesLocal();

    // Controles de llave privada
    private final Label lblRutaLlave = new Label("Llave privada (.key): Ninguna seleccionada");

    // Controles del formulario de orden
    private final TextField txtMonto = new TextField();
    private final TextField txtBeneficiario = new TextField();
    private final TextArea txtDescripcion = new TextArea();
    private final TextField txtReferenciaDoc = new TextField();
    private final Label lblAdjunto = new Label("Sin archivo adjunto (opcional si escribes referencia)");
    private String adjuntoBase64 = null;

    private final Button btnFirmarYEnviar = new Button("Firmar y Enviar Orden");
    private final Label lblEstado = new Label();

    // Tabla de mis órdenes
    private final ObservableList<OrdenResumenCliente> datosTabla = FXCollections.observableArrayList();
    private final TableView<OrdenResumenCliente> tablaOrdenes = new TableView<>(datosTabla);

    public VistaOperador(
            ServicioAuthCliente servicioAuth,
            ServicioOrdenesCliente servicioOrdenes,
            SesionCliente sesion,
            Runnable alCerrarSesion) {
        this.servicioAuth = servicioAuth;
        this.servicioOrdenes = servicioOrdenes;
        this.sesion = sesion;
        this.alCerrarSesion = alCerrarSesion;

        setPadding(new Insets(16));
        setTop(crearEncabezado());
        setCenter(crearContenidoCentral());

        // Cargamos automáticamente las órdenes del Operador al entrar
        cargarMisOrdenes();
    }

    private HBox crearEncabezado() {
        Label lblTitulo = new Label("SecureVault — Módulo OPERADOR (" + sesion.getUsername() + ")");
        lblTitulo.setStyle("-fx-font-size: 17px; -fx-font-weight: bold; -fx-text-fill: #1B4F72;");

        Button btnLogout = new Button("Cerrar Sesión");
        btnLogout.setStyle("-fx-background-color: #C0392B; -fx-text-fill: white; -fx-font-weight: bold;");
        btnLogout.setOnAction(e -> ejecutarLogout());

        HBox espaciador = new HBox();
        HBox.setHgrow(espaciador, Priority.ALWAYS);

        HBox barra = new HBox(12, lblTitulo, espaciador, btnLogout);
        barra.setAlignment(Pos.CENTER_LEFT);
        barra.setPadding(new Insets(0, 0, 12, 0));
        return barra;
    }

    private VBox crearContenidoCentral() {
        // --- 1. Sección de llave privada local (.key) ---
        Button btnCargarLlave = new Button("Cargar Llave Privada (.key)");
        btnCargarLlave.setOnAction(e -> seleccionarLlavePrivada());
        lblRutaLlave.setStyle("-fx-text-fill: #5D6D7E;");
        HBox barraLlave = new HBox(10, btnCargarLlave, lblRutaLlave);
        barraLlave.setAlignment(Pos.CENTER_LEFT);

        // --- 2. Formulario de Nueva Orden Crítica ---
        Label lblForm = new Label("Registrar Nueva Orden Financiera Crítica (Firmada con SHA256withRSA)");
        lblForm.setStyle("-fx-font-weight: bold;");

        txtMonto.setPromptText("Ej. 15000.00");
        txtBeneficiario.setPromptText("Ej. Proveedor Industrial S.A.");
        txtDescripcion.setPromptText("Descripción clara del pago (5 a 500 caracteres, sin saltos de línea)");
        txtDescripcion.setPrefRowCount(2);
        txtDescripcion.setWrapText(true);
        txtReferenciaDoc.setPromptText("Referencia de respaldo (ej. FACTURA-102) o adjunta archivo <= 32 KB");

        Button btnAdjuntar = new Button("Adjuntar Archivo (<= 32 KB)");
        btnAdjuntar.setOnAction(e -> seleccionarDocumentoRespaldo());
        Button btnQuitarAdjunto = new Button("Quitar");
        btnQuitarAdjunto.setOnAction(e -> {
            adjuntoBase64 = null;
            lblAdjunto.setText("Sin archivo adjunto (opcional si escribes referencia)");
        });
        HBox barraAdjunto = new HBox(8, btnAdjuntar, btnQuitarAdjunto, lblAdjunto);
        barraAdjunto.setAlignment(Pos.CENTER_LEFT);

        GridPane form = new GridPane();
        form.setHgap(10);
        form.setVgap(8);
        form.add(new Label("Monto:"), 0, 0);
        form.add(txtMonto, 1, 0);
        form.add(new Label("Beneficiario:"), 0, 1);
        form.add(txtBeneficiario, 1, 1);
        form.add(new Label("Descripción:"), 0, 2);
        form.add(txtDescripcion, 1, 2);
        form.add(new Label("Respaldo (texto):"), 0, 3);
        form.add(txtReferenciaDoc, 1, 3);
        form.add(new Label("Respaldo (archivo):"), 0, 4);
        form.add(barraAdjunto, 1, 4);
        GridPane.setHgrow(txtMonto, Priority.ALWAYS);
        GridPane.setHgrow(txtBeneficiario, Priority.ALWAYS);
        GridPane.setHgrow(txtDescripcion, Priority.ALWAYS);
        GridPane.setHgrow(txtReferenciaDoc, Priority.ALWAYS);

        btnFirmarYEnviar.setStyle("-fx-background-color: #1B4F72; -fx-text-fill: white; -fx-font-weight: bold;");
        btnFirmarYEnviar.setOnAction(e -> firmarYEnviarOrden());

        lblEstado.setWrapText(true);
        HBox barraEnvio = new HBox(12, btnFirmarYEnviar, lblEstado);
        barraEnvio.setAlignment(Pos.CENTER_LEFT);

        // --- 3. Tabla de Mis Órdenes (solo lectura; SIN botones de aprobar/rechazar) ---
        Label lblTabla = new Label("Mis Órdenes Registradas");
        lblTabla.setStyle("-fx-font-weight: bold;");
        Button btnActualizar = new Button("Actualizar");
        btnActualizar.setOnAction(e -> cargarMisOrdenes());

        HBox espaciador = new HBox();
        HBox.setHgrow(espaciador, Priority.ALWAYS);
        HBox barraTabla = new HBox(10, lblTabla, espaciador, btnActualizar);
        barraTabla.setAlignment(Pos.CENTER_LEFT);

        configurarTabla();
        VBox.setVgrow(tablaOrdenes, Priority.ALWAYS);

        VBox contenedor = new VBox(10,
                barraLlave,
                new Separator(),
                lblForm,
                form,
                barraEnvio,
                new Separator(),
                barraTabla,
                tablaOrdenes);
        return contenedor;
    }

    @SuppressWarnings("unchecked")
    private void configurarTabla() {
        TableColumn<OrdenResumenCliente, Long> colId = new TableColumn<>("ID");
        colId.setCellValueFactory(c -> new SimpleObjectProperty<>(c.getValue().getIdOrden()));
        colId.setPrefWidth(55);

        TableColumn<OrdenResumenCliente, String> colMonto = new TableColumn<>("Monto");
        colMonto.setCellValueFactory(c -> new SimpleStringProperty("$" + c.getValue().getMonto()));
        colMonto.setPrefWidth(105);

        TableColumn<OrdenResumenCliente, String> colBenef = new TableColumn<>("Beneficiario");
        colBenef.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getBeneficiario()));
        colBenef.setPrefWidth(170);

        TableColumn<OrdenResumenCliente, String> colDesc = new TableColumn<>("Descripción");
        colDesc.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getDescripcion()));
        colDesc.setPrefWidth(220);

        TableColumn<OrdenResumenCliente, String> colEstado = new TableColumn<>("Estado");
        colEstado.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getEstado()));
        colEstado.setPrefWidth(105);

        TableColumn<OrdenResumenCliente, String> colFecha = new TableColumn<>("Fecha");
        colFecha.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getFechaCreacion()));
        colFecha.setPrefWidth(155);

        tablaOrdenes.getColumns().setAll(colId, colMonto, colBenef, colDesc, colEstado, colFecha);
        tablaOrdenes.setPlaceholder(new Label("Aún no has registrado ninguna orden."));
    }

    private void seleccionarLlavePrivada() {
        FileChooser fc = new FileChooser();
        fc.setTitle("Seleccionar llave privada del Operador (.key)");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("Archivos de llave (*.key)", "*.key"));
        Window ventana = getScene() != null ? getScene().getWindow() : null;
        File archivo = fc.showOpenDialog(ventana);
        if (archivo != null) {
            gestorLlaves.establecerArchivoLlave(archivo);
            lblRutaLlave.setStyle("-fx-text-fill: #1E8449; -fx-font-weight: bold;");
            lblRutaLlave.setText("Llave cargada: " + archivo.getName()
                    + " (" + archivo.getParentFile().getName() + ")");
        }
    }

    private void seleccionarDocumentoRespaldo() {
        FileChooser fc = new FileChooser();
        fc.setTitle("Adjuntar documento de respaldo (máximo 32 KB)");
        fc.getExtensionFilters().addAll(
                new FileChooser.ExtensionFilter("Documentos permitidos (*.pdf, *.txt, *.png, *.jpg)",
                        "*.pdf", "*.txt", "*.png", "*.jpg"),
                new FileChooser.ExtensionFilter("Todos los archivos", "*.*"));
        Window ventana = getScene() != null ? getScene().getWindow() : null;
        File archivo = fc.showOpenDialog(ventana);
        if (archivo == null) {
            return;
        }
        if (archivo.length() == 0 || archivo.length() > MAX_BYTES_ADJUNTO) {
            mostrarAlerta(Alert.AlertType.WARNING, "Archivo fuera de límite",
                    "El documento debe pesar entre 1 byte y 32 KB (peso actual: " + archivo.length() + " bytes).");
            return;
        }
        try {
            byte[] bytes = Files.readAllBytes(archivo.toPath());
            String b64 = Base64.getEncoder().encodeToString(bytes);
            adjuntoBase64 = "ARCHIVO:" + archivo.getName() + ":" + b64;
            lblAdjunto.setText("Adjunto listo: " + archivo.getName() + " (" + archivo.length() + " bytes)");
        } catch (IOException ex) {
            mostrarAlerta(Alert.AlertType.ERROR, "Error al leer archivo", ex.getMessage());
        }
    }

    private void firmarYEnviarOrden() {
        if (!gestorLlaves.tieneLlaveCargada()) {
            mostrarAlerta(Alert.AlertType.WARNING, "Falta llave privada",
                    "Primero selecciona tu archivo de llave privada (.key) para poder firmar la orden.");
            return;
        }

        String monto = txtMonto.getText();
        String beneficiario = txtBeneficiario.getText();
        // Quitamos saltos de línea accidentales en el TextArea para cumplir DescripcionOrden
        String descripcion = txtDescripcion.getText() == null
                ? "" : txtDescripcion.getText().replace('\n', ' ').replace('\r', ' ');
        String documento = (adjuntoBase64 != null) ? adjuntoBase64 : txtReferenciaDoc.getText();

        btnFirmarYEnviar.setDisable(true);
        lblEstado.setStyle("-fx-text-fill: #2C3E50;");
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
                lblEstado.setStyle("-fx-text-fill: #1E8449; -fx-font-weight: bold;");
                lblEstado.setText("¡Orden firmada, verificada y guardada cifrada en MySQL!");
                limpiarFormulario();
                cargarMisOrdenes();
                mostrarAlerta(Alert.AlertType.INFORMATION, "Orden registrada", resp.getMensaje());
            } else {
                String detalle = (resp != null)
                        ? "[" + resp.getCodigo() + "] " + resp.getMensaje()
                        : "Sin respuesta del servidor.";
                lblEstado.setStyle("-fx-text-fill: #C0392B; -fx-font-weight: bold;");
                lblEstado.setText(detalle);
                mostrarAlerta(Alert.AlertType.ERROR, "Orden rechazada por el Core", detalle);
            }
        });

        tarea.setOnFailed(e -> {
            btnFirmarYEnviar.setDisable(false);
            Throwable ex = tarea.getException();
            String msg = ex != null && ex.getMessage() != null ? ex.getMessage() : "Error inesperado.";
            lblEstado.setStyle("-fx-text-fill: #C0392B; -fx-font-weight: bold;");
            lblEstado.setText(msg);
            mostrarAlerta(Alert.AlertType.ERROR, "No se pudo enviar la orden", msg);
        });

        Thread hilo = new Thread(tarea, "sv-crear-orden");
        hilo.setDaemon(true);
        hilo.start();
    }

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
            lblEstado.setStyle("-fx-text-fill: #C0392B;");
            lblEstado.setText("Error al cargar órdenes: " + (ex != null ? ex.getMessage() : ""));
        });
        Thread hilo = new Thread(tarea, "sv-listar-ordenes");
        hilo.setDaemon(true);
        hilo.start();
    }

    private void ejecutarLogout() {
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

    private void limpiarFormulario() {
        txtMonto.clear();
        txtBeneficiario.clear();
        txtDescripcion.clear();
        txtReferenciaDoc.clear();
        adjuntoBase64 = null;
        lblAdjunto.setText("Sin archivo adjunto (opcional si escribes referencia)");
    }

    private static void mostrarAlerta(Alert.AlertType tipo, String titulo, String mensaje) {
        Alert alerta = new Alert(tipo);
        alerta.setTitle(titulo);
        alerta.setHeaderText(null);
        alerta.setContentText(mensaje);
        alerta.showAndWait();
    }
}