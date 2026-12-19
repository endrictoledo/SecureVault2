package securevault.cliente2;

import javafx.application.Application;
import javafx.scene.Scene;
import javafx.scene.layout.StackPane;
import javafx.stage.Stage;
import securevault.cliente2.red.ClienteTransporteHibrido;
import securevault.cliente2.seguridad.ServicioAuthCliente;
import securevault.cliente2.seguridad.SesionCliente;
import securevault.cliente2.vista.VistaLogin;
import securevault.cliente2.vista.VistaSesionAutenticada;

/**
 * Punto de entrada JavaFX de SecureVault-Cliente2.
 */
public class SecureVaultCliente2 extends Application {

    private final StackPane raiz = new StackPane();
    private Stage escenarioPrincipal;
    private ServicioAuthCliente servicioAuth;
    private SesionCliente sesionActiva;

    @Override
    public void start(Stage stage) {
        this.escenarioPrincipal = stage;
        ClienteTransporteHibrido transporte = new ClienteTransporteHibrido();
        this.servicioAuth = new ServicioAuthCliente(transporte);

        mostrarLogin();

        Scene escena = new Scene(raiz, 500, 540);
        escenarioPrincipal.setTitle("SecureVault2 — Cliente Seguro");
        escenarioPrincipal.setScene(escena);
        escenarioPrincipal.show();
    }

    private void mostrarLogin() {
        VistaLogin vistaLogin = new VistaLogin(servicioAuth, sesion -> {
            this.sesionActiva = sesion;
            mostrarSesion(sesion);
        });
        raiz.getChildren().setAll(vistaLogin);
    }

    private void mostrarSesion(SesionCliente sesion) {
        VistaSesionAutenticada vistaSesion = new VistaSesionAutenticada(
                servicioAuth,
                sesion,
                () -> {
                    this.sesionActiva = null;
                    mostrarLogin();
                });
        raiz.getChildren().setAll(vistaSesion);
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
