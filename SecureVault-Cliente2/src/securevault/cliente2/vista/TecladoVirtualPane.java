package securevault.cliente2.vista;

import java.security.SecureRandom;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import securevault.cliente2.seguridad.BufferPinSeguro;
import securevault.cliente2.seguridad.SecretoSeguro;

/**
 * Teclado Virtual en pantalla (anti-keylogger) para captura de PIN/MFA de 6 a 8 dígitos.
 * Mezcla aleatoriamente los dígitos y resguarda la entrada en {@link BufferPinSeguro}.
 */
public final class TecladoVirtualPane extends VBox {

    public static final int MIN_DIGITOS_DEFAULT = 6;
    public static final int MAX_DIGITOS_DEFAULT = 6;

    private static final int TOTAL_DIGITOS = 10;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final BufferPinSeguro bufferPin;
    private final Circle[] indicadores;
    private final Button[] botonesDigitos = new Button[TOTAL_DIGITOS];
    private final Runnable alCambiarLongitud;

    public TecladoVirtualPane(Runnable alCambiarLongitud) {
        this(MIN_DIGITOS_DEFAULT, MAX_DIGITOS_DEFAULT, alCambiarLongitud);
    }

    public TecladoVirtualPane(int minDigitos, int maxDigitos, Runnable alCambiarLongitud) {
        this.bufferPin = new BufferPinSeguro(minDigitos, maxDigitos);
        this.indicadores = new Circle[maxDigitos];
        this.alCambiarLongitud = alCambiarLongitud;

        setSpacing(12);
        setAlignment(Pos.CENTER);
        setPadding(new Insets(10));

        HBox cajaIndicadores = new HBox(10);
        cajaIndicadores.setAlignment(Pos.CENTER);
        for (int i = 0; i < maxDigitos; i++) {
            Circle punto = new Circle(7.0);
            indicadores[i] = punto;
            cajaIndicadores.getChildren().add(punto);
        }

        GridPane cuadricula = new GridPane();
        cuadricula.setHgap(8);
        cuadricula.setVgap(8);
        cuadricula.setAlignment(Pos.CENTER);

        for (int i = 0; i < 9; i++) {
            Button btn = crearBotonDigito();
            botonesDigitos[i] = btn;
            cuadricula.add(btn, i % 3, i / 3);
        }

        Button btnLimpiar = new Button("Limpiar");
        btnLimpiar.setPrefSize(78, 42);
        btnLimpiar.setFocusTraversable(false);
        btnLimpiar.setOnAction(e -> limpiarDigitos());

        Button btnUltimo = crearBotonDigito();
        botonesDigitos[9] = btnUltimo;

        Button btnBorrar = new Button("Borrar");
        btnBorrar.setPrefSize(78, 42);
        btnBorrar.setFocusTraversable(false);
        btnBorrar.setOnAction(e -> retroceder());

        cuadricula.add(btnLimpiar, 0, 3);
        cuadricula.add(btnUltimo, 1, 3);
        cuadricula.add(btnBorrar, 2, 3);

        getChildren().addAll(cajaIndicadores, cuadricula);
        reiniciarYMezclar();
    }

    private Button crearBotonDigito() {
        Button btn = new Button();
        btn.setPrefSize(78, 42);
        btn.setFocusTraversable(false);
        btn.setStyle("-fx-font-size: 15px; -fx-font-weight: bold;");
        btn.setOnAction(e -> {
            Object dato = btn.getUserData();
            if (dato instanceof Character) {
                agregarDigito(((Character) dato).charValue());
            }
        });
        return btn;
    }

    public void reiniciarYMezclar() {
        limpiarDigitos();
        char[] digitos = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9'};
        for (int i = digitos.length - 1; i > 0; i--) {
            int j = SECURE_RANDOM.nextInt(i + 1);
            char tmp = digitos[i];
            digitos[i] = digitos[j];
            digitos[j] = tmp;
        }
        for (int i = 0; i < TOTAL_DIGITOS; i++) {
            botonesDigitos[i].setText(String.valueOf(digitos[i]));
            botonesDigitos[i].setUserData(Character.valueOf(digitos[i]));
        }
    }

    public void limpiarDigitos() {
        bufferPin.limpiar();
        actualizarIndicadores();
    }

    public boolean estaListoParaEnviar() {
        return bufferPin.estaListo();
    }

    public SecretoSeguro consumirComoSecretoSeguro() {
        SecretoSeguro secreto = bufferPin.consumirComoSecretoSeguro();
        actualizarIndicadores();
        return secreto;
    }

    private void agregarDigito(char digito) {
        if (bufferPin.agregarDigito(digito)) {
            actualizarIndicadores();
        }
    }

    private void retroceder() {
        if (bufferPin.retroceder()) {
            actualizarIndicadores();
        }
    }

    private void actualizarIndicadores() {
        int actual = bufferPin.getLongitud();
        int min = bufferPin.getMinDigitos();
        int max = bufferPin.getMaxDigitos();
        for (int i = 0; i < max; i++) {
            if (i < actual) {
                indicadores[i].setFill(Color.web("#1B4F72"));
                indicadores[i].setStroke(Color.web("#1B4F72"));
            } else {
                indicadores[i].setFill(Color.TRANSPARENT);
                indicadores[i].setStroke(i < min ? Color.web("#5D6D7E") : Color.web("#BDC3C7"));
            }
        }
        if (alCambiarLongitud != null) {
            alCambiarLongitud.run();
        }
    }
}
