package securevault.cliente2;

import java.io.IOException;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;

/**
 * Arnés independiente de pentesting controlado modelado a partir de {@code EjemploJWTFX}.
 * Permanece intencionalmente sin referencias desde {@link SecureVaultCliente2} y debe
 * excluirse de cualquier despliegue en producción.
 */
public class ClienteMaliciosoApp extends Application {

    private static final String FXML_PATH = "/securevault/cliente2/vista/ClienteMaliciosoView.fxml";
    private static final String WINDOW_TITLE = "SecureVault2 — Cliente Malicioso (Simulación de Ataque)";

    @Override
    public void start(Stage primaryStage) throws IOException {
        Parent root = FXMLLoader.load(ClienteMaliciosoApp.class.getResource(FXML_PATH));
        Scene scene = new Scene(root);
        primaryStage.setTitle(WINDOW_TITLE);
        primaryStage.setScene(scene);
        primaryStage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}
