package securevault.cliente2.vista;

import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.VBox;
import securevault.cliente2.seguridad.ServicioAuthCliente;
import securevault.cliente2.seguridad.SesionCliente;

/**
 * Vista base tras iniciar sesión (Día 4): muestra usuario, rol y permite cerrar sesión revocando el token.
 */
public final class VistaSesionAutenticada extends VBox {

    public VistaSesionAutenticada(
            final ServicioAuthCliente servicioAuth,
            final SesionCliente sesion,
            final Runnable alCerrarSesion) {
        setSpacing(14);
        setPadding(new Insets(28));
        setAlignment(Pos.CENTER);

        Label titulo = new Label("SecureVault — Sesión Autenticada");
        titulo.setStyle("-fx-font-size: 18px; -fx-font-weight: bold;");

        Label lblUsuario = new Label("Usuario: " + sesion.getUsername());
        Label lblRol = new Label("Rol asignado (RBAC): " + sesion.getRol());
        Label lblDetalle = new Label(
                "Autenticación MFA completada y Token emitido por el Core.\n"
                + "Las vistas operativas del rol se conectarán en Día 5 y Día 6.");
        lblDetalle.setWrapText(true);

        final Label lblEstado = new Label();
        final Button btnLogout = new Button("Cerrar Sesión (Revocar Token)");
        btnLogout.setOnAction(e -> {
            btnLogout.setDisable(true);
            lblEstado.setText("Revocando token en el Core...");
            Task<Void> tarea = new Task<Void>() {
                @Override
                protected Void call() throws Exception {
                    servicioAuth.logout(sesion);
                    return null;
                }
            };
            tarea.setOnSucceeded(ev -> alCerrarSesion.run());
            tarea.setOnFailed(ev -> {
                sesion.cerrar();
                alCerrarSesion.run();
            });
            Thread h = new Thread(tarea, "sv-cliente-logout");
            h.setDaemon(true);
            h.start();
        });

        getChildren().addAll(titulo, lblUsuario, lblRol, lblDetalle, btnLogout, lblEstado);
    }
}
