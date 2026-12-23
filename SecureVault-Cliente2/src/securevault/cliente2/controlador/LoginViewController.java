package securevault.cliente2.controlador;

import java.util.function.Consumer;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import securevault.cliente2.seguridad.SecretoSeguro;
import securevault.cliente2.seguridad.ServicioAuthCliente;
import securevault.cliente2.seguridad.SesionCliente;
import securevault.cliente2.vista.TecladoVirtualPane;

/**
 * Controlador FXML de la pantalla de inicio de sesión (LoginView.fxml).
 *
 * Implementa el flujo de autenticación en 2 factores (2FA/MFA):
 * - Paso 1: Captura usuario y contraseña. Extrae los caracteres de la contraseña directo a
 *   char[] dentro de SecretoSeguro (patrón Read-Once) y borra inmediatamente el PasswordField.
 * - Paso 2: Si el Core aprueba el primer factor, muestra el TecladoVirtualPane (anti-keylogger)
 *   para ingresar el PIN de 6 dígitos sin usar teclado físico ni Strings concatenados.
 */
public final class LoginViewController {

    @FXML
    private VBox cajaCredenciales;
    @FXML
    private TextField campoUsuario;
    @FXML
    private PasswordField campoPassword;
    @FXML
    private Button btnIniciar;

    @FXML
    private VBox cajaMfa;
    @FXML
    private Label lblInfoMfa;
    @FXML
    private VBox contenedorTeclado;
    @FXML
    private Button btnVerificarMfa;
    @FXML
    private Button btnCancelarMfa;

    @FXML
    private ProgressIndicator indicadorCarga;
    @FXML
    private Label lblEstado;

    private TecladoVirtualPane tecladoVirtual;
    private ServicioAuthCliente servicioAuth;
    private Consumer<SesionCliente> alAutenticar;
    private String challengeIdPendiente;

    /**
     * Método llamado automáticamente por JavaFX al cargar LoginView.fxml.
     * Monta nuestro componente personalizado TecladoVirtualPane dentro del contenedor FXML.
     */
    @FXML
    private void initialize() {
        // Guardamos el guardia 'if (tecladoVirtual != null)' porque el constructor de
        // TecladoVirtualPane dispara el callback al mezclar botones por primera vez.
        tecladoVirtual = new TecladoVirtualPane(new Runnable() {
            @Override
            public void run() {
                if (tecladoVirtual != null && btnVerificarMfa != null) {
                    btnVerificarMfa.setDisable(!tecladoVirtual.estaListoParaEnviar());
                }
            }
        });
        contenedorTeclado.getChildren().setAll(tecladoVirtual);
        btnVerificarMfa.setDisable(true);
    }

    /**
     * Inyecta el servicio de autenticación y el callback que abrirá la pantalla del rol
     * (Operador, Autorizador o Auditor) una vez completado el MFA.
     */
    public void inicializar(ServicioAuthCliente servicioAuth, Consumer<SesionCliente> alAutenticar) {
        this.servicioAuth = servicioAuth;
        this.alAutenticar = alAutenticar;
    }

    /**
     * Acción del botón "Iniciar Sesión" (Paso 1).
     * Extrae la contraseña carácter por carácter en un char[] para evitar crear Strings
     * persistentes en el String Pool de Java, la encapsula en SecretoSeguro y limpia el campo.
     */
    @FXML
    private void handleIniciarSesion() {
        final String username = campoUsuario.getText() == null ? "" : campoUsuario.getText().trim();
        CharSequence seq = campoPassword.getCharacters();
        if (username.isEmpty() || seq.length() == 0) {
            mostrarError("Ingresa usuario y contraseña.");
            return;
        }

        // Copiamos carácter por carácter sin usar getText() (que crearía un String extra)
        char[] chars = new char[seq.length()];
        for (int i = 0; i < chars.length; i++) {
            chars[i] = seq.charAt(i);
        }
        campoPassword.clear();
        final SecretoSeguro passwordSecreto = new SecretoSeguro(chars);
        // Borramos el arreglo temporal de inmediato (los bytes viven protegidos en SecretoSeguro)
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

    /**
     * Acción del botón "Verificar PIN MFA" (Paso 2).
     * Consume el PIN del teclado virtual como SecretoSeguro (borrando el buffer interno)
     * y lo envía cifrado al Core para recibir el Token firmado de sesión.
     */
    @FXML
    private void handleVerificarMfa() {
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
            // Re-mezclamos los botones del teclado virtual tras cada fallo
            tecladoVirtual.reiniciarYMezclar();
            Throwable ex = tarea.getException();
            mostrarError(ex != null && ex.getMessage() != null
                    ? ex.getMessage()
                    : "PIN MFA inválido.");
        });
        ejecutarEnFondo(tarea);
    }

    /**
     * Acción del botón "Cancelar" en el paso MFA: limpia los dígitos y regresa al Paso 1.
     */
    @FXML
    private void handleCancelarMfa() {
        challengeIdPendiente = null;
        tecladoVirtual.limpiarDigitos();
        cajaMfa.setVisible(false);
        cajaMfa.setManaged(false);
        cajaCredenciales.setVisible(true);
        cajaCredenciales.setManaged(true);
        lblEstado.setText("");
    }

    /**
     * Oculta el formulario de credenciales y muestra el teclado virtual mezclado al azar.
     */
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

    /**
     * Activa o desactiva controles mientras viaja la petición de red para evitar doble clic.
     */
    private void establecerOcupado(boolean ocupado, String mensaje) {
        indicadorCarga.setVisible(ocupado);
        btnIniciar.setDisable(ocupado);
        btnVerificarMfa.setDisable(ocupado || !tecladoVirtual.estaListoParaEnviar());
        btnCancelarMfa.setDisable(ocupado);
        lblEstado.setStyle("-fx-font-size: 12px; -fx-text-fill: #2c3e50;");
        lblEstado.setText(mensaje);
    }

    /**
     * Muestra mensajes de error limpios en rojo sin cerrar la ventana ni exponer stack traces.
     */
    private void mostrarError(String mensaje) {
        lblEstado.setStyle("-fx-font-size: 12px; -fx-text-fill: #c0392b; -fx-font-weight: bold;");
        lblEstado.setText(mensaje);
    }

    /**
     * Ejecuta la tarea de red en un hilo secundario (daemon) para no congelar la interfaz JavaFX.
     */
    private static void ejecutarEnFondo(Task<?> tarea) {
        Thread hilo = new Thread(tarea, "sv-cliente-auth");
        hilo.setDaemon(true);
        hilo.start();
    }
}
