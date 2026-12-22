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
import securevault.cliente2.red.ClienteTransporteHibrido;
import securevault.cliente2.seguridad.ServicioAuthCliente;
import securevault.cliente2.seguridad.ServicioBitacoraCliente;
import securevault.cliente2.seguridad.ServicioOrdenesCliente;
import securevault.cliente2.seguridad.SesionCliente;
import securevault.cliente2.vista.VistaLogin;
import securevault.cliente2.vista.VistaOperador;

/**
 * Punto de entrada JavaFX de SecureVault-Cliente2. Redirige automáticamente a
 * la vista aislada según el rol firmado dentro del Token: OPERADOR ->
 * VistaOperador | AUTORIZADOR -> AutorizadorView.fxml | AUDITOR ->
 * AuditorView.fxml
 */
public class SecureVaultCliente2 extends Application {

    private final StackPane raiz = new StackPane();
    private Stage escenarioPrincipal;
    private ServicioAuthCliente servicioAuth;
    private ServicioOrdenesCliente servicioOrdenes;
    private ServicioBitacoraCliente servicioBitacora;
    private SesionCliente sesionActiva;

    @Override
    public void start(Stage stage) {
        this.escenarioPrincipal = stage;
        ClienteTransporteHibrido transporte = new ClienteTransporteHibrido();
        this.servicioAuth = new ServicioAuthCliente(transporte);
        this.servicioOrdenes = new ServicioOrdenesCliente(transporte);
        this.servicioBitacora = new ServicioBitacoraCliente(transporte);

        mostrarLogin();

        Scene escena = new Scene(raiz, 520, 560);
        escenarioPrincipal.setTitle("SecureVault2 — Cliente Seguro");
        escenarioPrincipal.setScene(escena);
        escenarioPrincipal.show();
    }

    private void mostrarLogin() {
        VistaLogin vistaLogin = new VistaLogin(servicioAuth, sesion -> {
            this.sesionActiva = sesion;
            mostrarVistaPorRol(sesion);
        });
        raiz.getChildren().setAll(vistaLogin);
        escenarioPrincipal.setWidth(520);
        escenarioPrincipal.setHeight(560);
    }

    private void mostrarVistaPorRol(SesionCliente sesion) {
        Runnable alSalir = () -> {
            this.sesionActiva = null;
            mostrarLogin();
        };

        String rol = sesion.getRol();
        try {
            if ("OPERADOR".equals(rol)) {
                VistaOperador vistaOp = new VistaOperador(servicioAuth, servicioOrdenes, sesion, alSalir);
                raiz.getChildren().setAll(vistaOp);
                escenarioPrincipal.setWidth(900);
                escenarioPrincipal.setHeight(680);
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
