package securevault.cliente2;

import java.io.IOException;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.layout.StackPane;
import javafx.stage.Stage;
import securevault.cliente2.controlador.AuditorViewController;
import securevault.cliente2.controlador.AutorizadorViewController;
import securevault.cliente2.controlador.LoginViewController;
import securevault.cliente2.controlador.OperadorViewController;
import securevault.cliente2.red.ClienteTransporteHibrido;
import securevault.cliente2.seguridad.ServicioAuthCliente;
import securevault.cliente2.seguridad.ServicioBitacoraCliente;
import securevault.cliente2.seguridad.ServicioOrdenesCliente;
import securevault.cliente2.seguridad.SesionCliente;

/**
 * Punto de entrada JavaFX de SecureVault-Cliente2.
 *
 * Todas las pantallas están construidas con FXML + Controlador para mantener separación
 * limpia entre vista y lógica:
 * - Acceso: LoginView.fxml (Login + Teclado Virtual MFA)
 * - OPERADOR -> OperadorView.fxml
 * - AUTORIZADOR -> AutorizadorView.fxml
 * - AUDITOR -> AuditorView.fxml
 */
public class SecureVaultCliente2 extends Application {

    private final StackPane raiz = new StackPane();
    private Stage escenarioPrincipal;
    private ServicioAuthCliente servicioAuth;
    private ServicioOrdenesCliente servicioOrdenes;
    private ServicioBitacoraCliente servicioBitacora;
    private SesionCliente sesionActiva;

    /**
     * Inicializa los servicios de comunicación segura hacia el Proxy (127.0.0.1:8443)
     * y muestra la pantalla de inicio de sesión.
     */
    @Override
    public void start(Stage stage) {
        this.escenarioPrincipal = stage;
        ClienteTransporteHibrido transporte = new ClienteTransporteHibrido();
        this.servicioAuth = new ServicioAuthCliente(transporte);
        this.servicioOrdenes = new ServicioOrdenesCliente(transporte);
        this.servicioBitacora = new ServicioBitacoraCliente(transporte);

        mostrarLogin();

        Scene escena = new Scene(raiz, 540, 580);
        escenarioPrincipal.setTitle("SecureVault2 — Cliente Seguro");
        escenarioPrincipal.setScene(escena);
        escenarioPrincipal.show();
    }

    /**
     * Carga LoginView.fxml mediante FXMLLoader e inyecta el callback que abrirá
     * la vista aislada correspondiente al rol autenticado.
     */
    private void mostrarLogin() {
        try {
            FXMLLoader loader = new FXMLLoader(
                    getClass().getResource("/securevault/cliente2/vista/LoginView.fxml"));
            Parent vistaLogin = loader.load();
            LoginViewController ctrl = loader.getController();
            ctrl.inicializar(servicioAuth, sesion -> {
                this.sesionActiva = sesion;
                mostrarVistaPorRol(sesion);
            });
            raiz.getChildren().setAll(vistaLogin);
            escenarioPrincipal.setWidth(540);
            escenarioPrincipal.setHeight(580);
        } catch (IOException ex) {
            mostrarError("No se pudo cargar LoginView.fxml: " + ex.getMessage());
        }
    }

    /**
     * Enrutador post-login: carga la vista FXML exclusiva del rol firmado dentro del Token.
     * Ningún usuario puede abrir pantallas de otro rol (aislamiento visual + RBAC en Core).
     */
    private void mostrarVistaPorRol(SesionCliente sesion) {
        Runnable alSalir = () -> {
            this.sesionActiva = null;
            mostrarLogin();
        };

        String rol = sesion.getRol();
        try {
            if ("OPERADOR".equals(rol)) {
                FXMLLoader loader = new FXMLLoader(
                        getClass().getResource("/securevault/cliente2/vista/OperadorView.fxml"));
                Parent vistaOp = loader.load();
                OperadorViewController ctrl = loader.getController();
                ctrl.inicializarSesion(servicioAuth, servicioOrdenes, sesion, alSalir);
                raiz.getChildren().setAll(vistaOp);
                escenarioPrincipal.setWidth(940);
                escenarioPrincipal.setHeight(700);
            } else if ("AUTORIZADOR".equals(rol)) {
                FXMLLoader loader = new FXMLLoader(
                        getClass().getResource("/securevault/cliente2/vista/AutorizadorView.fxml"));
                Parent vistaAut = loader.load();
                AutorizadorViewController ctrl = loader.getController();
                ctrl.inicializarSesion(servicioAuth, servicioOrdenes, sesion, alSalir);
                raiz.getChildren().setAll(vistaAut);
                escenarioPrincipal.setWidth(1060);
                escenarioPrincipal.setHeight(710);
            } else if ("AUDITOR".equals(rol)) {
                FXMLLoader loader = new FXMLLoader(
                        getClass().getResource("/securevault/cliente2/vista/AuditorView.fxml"));
                Parent vistaAud = loader.load();
                AuditorViewController ctrl = loader.getController();
                ctrl.inicializarSesion(servicioAuth, servicioBitacora, sesion, alSalir);
                raiz.getChildren().setAll(vistaAud);
                escenarioPrincipal.setWidth(1120);
                escenarioPrincipal.setHeight(710);
            } else {
                mostrarError("Rol no reconocido: " + rol);
                mostrarLogin();
            }
        } catch (IOException ex) {
            mostrarError("No se pudo cargar la vista FXML para el rol " + rol + ": " + ex.getMessage());
            mostrarLogin();
        }
    }

    private static void mostrarError(String mensaje) {
        Alert alerta = new Alert(Alert.AlertType.ERROR);
        alerta.setTitle("Error de interfaz");
        alerta.setHeaderText(null);
        alerta.setContentText(mensaje);
        alerta.showAndWait();
    }

    /**
     * Si el usuario cierra la ventana con la X, limpia el token de sesión en memoria RAM.
     */
    @Override
    public void stop() {
        if (sesionActiva != null) {
            sesionActiva.cerrar();
        }
    }

    public static void main(String[] args) {
        launch(args);
    }
}
