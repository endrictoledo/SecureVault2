package securevault.cliente2.vista;

import java.util.function.Consumer;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import securevault.cliente2.seguridad.SecretoSeguro;
import securevault.cliente2.seguridad.ServicioAuthCliente;
import securevault.cliente2.seguridad.SesionCliente;

/**
 * Pantalla de Login en 2 pasos: Paso 1: usuario y contraseña (extraída a
 * {@link SecretoSeguro}). Paso 2: PIN MFA capturado exclusivamente con
 * {@link TecladoVirtualPane}.
 */
public final class VistaLogin extends VBox {

    private final ServicioAuthCliente servicioAuth;
    private final Consumer<SesionCliente> alAutenticar;

    private final VBox cajaCredenciales = new VBox(10);
    private final TextField campoUsuario = new TextField();
    private final PasswordField campoPassword = new PasswordField();
    private final Button btnIniciar = new Button("Iniciar Sesión");

    private final VBox cajaMfa = new VBox(10);
    private final Label lblInfoMfa = new Label();
    private final TecladoVirtualPane tecladoVirtual;
    private final Button btnVerificarMfa = new Button("Verificar PIN MFA");
    private final Button btnCancelarMfa = new Button("Cancelar");

    private final Label lblEstado = new Label();
    private final ProgressIndicator indicadorCarga = new ProgressIndicator();

    private String challengeIdPendiente;

    public VistaLogin(ServicioAuthCliente servicioAuth, Consumer<SesionCliente> alAutenticar) {
        this.servicioAuth = servicioAuth;
        this.alAutenticar = alAutenticar;

        setSpacing(14);
        setPadding(new Insets(24));
        setAlignment(Pos.CENTER);

        Label lblTitulo = new Label("SecureVault — Acceso Seguro");
        lblTitulo.setStyle("-fx-font-size: 18px; -fx-font-weight: bold;");

        campoUsuario.setPromptText("Usuario (ej. operador1)");
        campoPassword.setPromptText("Contraseña");
        btnIniciar.setMaxWidth(Double.MAX_VALUE);
        btnIniciar.setDefaultButton(true);
        btnIniciar.setOnAction(e -> enviarCredenciales());

        cajaCredenciales.getChildren().addAll(
                new Label("Usuario:"),
                campoUsuario,
                new Label("Contraseña:"),
                campoPassword,
                btnIniciar);

        tecladoVirtual = new TecladoVirtualPane(new Runnable() {
            @Override
            public void run() {
                if (tecladoVirtual != null) {
                    btnVerificarMfa.setDisable(!tecladoVirtual.estaListoParaEnviar());
                }
            }
        });

        btnVerificarMfa.setDisable(true);
        btnVerificarMfa.setOnAction(e -> enviarMfa());
        btnCancelarMfa.setOnAction(e -> volverACredenciales());

        HBox accionesMfa = new HBox(10, btnCancelarMfa, btnVerificarMfa);
        accionesMfa.setAlignment(Pos.CENTER);

        cajaMfa.setAlignment(Pos.CENTER);
        cajaMfa.getChildren().addAll(lblInfoMfa, tecladoVirtual, accionesMfa);
        cajaMfa.setVisible(false);
        cajaMfa.setManaged(false);

        indicadorCarga.setMaxSize(24, 24);
        indicadorCarga.setVisible(false);
        lblEstado.setWrapText(true);

        getChildren().addAll(lblTitulo, cajaCredenciales, cajaMfa, indicadorCarga, lblEstado);
    }

    private void enviarCredenciales() {
        final String username = campoUsuario.getText() == null ? "" : campoUsuario.getText().trim();
        CharSequence seq = campoPassword.getCharacters();
        if (username.isEmpty() || seq.length() == 0) {
            mostrarError("Ingresa usuario y contraseña.");
            return;
        }

        char[] chars = new char[seq.length()];
        for (int i = 0; i < chars.length; i++) {
            chars[i] = seq.charAt(i);
        }
        campoPassword.clear();
        final SecretoSeguro passwordSecreto = new SecretoSeguro(chars);
        SecretoSeguro.limpiarArreglo(chars);

        establecerOcupado(true, "Autenticando credenciales (cifrado híbrido RSA + AES)...");
        Task<ServicioAuthCliente.ResultadoDesafioMfa> tarea = new Task<ServicioAuthCliente.ResultadoDesafioMfa>() {
            @Override
            protected ServicioAuthCliente.ResultadoDesafioMfa call() throws Exception {
                return servicioAuth.login(username, passwordSecreto);
            }
        };
        tarea.setOnSucceeded(e -> {
            passwordSecreto.close();
            establecerOcupado(false, "");
            ServicioAuthCliente.ResultadoDesafioMfa desafio = tarea.getValue();
            challengeIdPendiente = desafio.getChallengeId();
            mostrarPasoMfa(desafio.getExpiraEnSeg());
        });
        tarea.setOnFailed(e -> {
            passwordSecreto.close();
            establecerOcupado(false, "");
            Throwable ex = tarea.getException();
            mostrarError(ex != null && ex.getMessage() != null
                    ? ex.getMessage()
                    : "Error de autenticación.");
        });
        ejecutarEnFondo(tarea);
    }

    private void enviarMfa() {
        if (challengeIdPendiente == null || !tecladoVirtual.estaListoParaEnviar()) {
            mostrarError("Ingresa tu PIN MFA completo usando el teclado virtual.");
            return;
        }
        final SecretoSeguro pinSecreto = tecladoVirtual.consumirComoSecretoSeguro();
        final String challengeId = challengeIdPendiente;

        establecerOcupado(true, "Verificando PIN MFA y emitiendo Token...");
        Task<SesionCliente> tarea = new Task<SesionCliente>() {
            @Override
            protected SesionCliente call() throws Exception {
                return servicioAuth.verificarMfa(challengeId, pinSecreto);
            }
        };
        tarea.setOnSucceeded(e -> {
            pinSecreto.close();
            establecerOcupado(false, "");
            challengeIdPendiente = null;
            alAutenticar.accept(tarea.getValue());
        });
        tarea.setOnFailed(e -> {
            pinSecreto.close();
            establecerOcupado(false, "");
            tecladoVirtual.reiniciarYMezclar();
            Throwable ex = tarea.getException();
            mostrarError(ex != null && ex.getMessage() != null
                    ? ex.getMessage()
                    : "PIN MFA inválido.");
        });
        ejecutarEnFondo(tarea);
    }

    private void mostrarPasoMfa(long expiraEnSeg) {
        cajaCredenciales.setVisible(false);
        cajaCredenciales.setManaged(false);
        cajaMfa.setVisible(true);
        cajaMfa.setManaged(true);
        lblInfoMfa.setText("Ingresa tu PIN MFA en el teclado virtual (expira en "
                + expiraEnSeg + " s):");
        tecladoVirtual.reiniciarYMezclar();
        lblEstado.setText("");
    }

    private void volverACredenciales() {
        challengeIdPendiente = null;
        tecladoVirtual.limpiarDigitos();
        cajaMfa.setVisible(false);
        cajaMfa.setManaged(false);
        cajaCredenciales.setVisible(true);
        cajaCredenciales.setManaged(true);
        lblEstado.setText("");
    }

    private void establecerOcupado(boolean ocupado, String mensaje) {
        indicadorCarga.setVisible(ocupado);
        btnIniciar.setDisable(ocupado);
        btnVerificarMfa.setDisable(ocupado || !tecladoVirtual.estaListoParaEnviar());
        btnCancelarMfa.setDisable(ocupado);
        lblEstado.setStyle("-fx-text-fill: #2C3E50;");
        lblEstado.setText(mensaje);
    }

    private void mostrarError(String mensaje) {
        lblEstado.setStyle("-fx-text-fill: #C0392B;");
        lblEstado.setText(mensaje);
    }

    private static void ejecutarEnFondo(Task<?> tarea) {
        Thread hilo = new Thread(tarea, "sv-cliente-auth");
        hilo.setDaemon(true);
        hilo.start();
    }
}
