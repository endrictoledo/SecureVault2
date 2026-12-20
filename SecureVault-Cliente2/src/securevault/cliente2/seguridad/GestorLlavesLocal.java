package securevault.cliente2.seguridad;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
import java.util.Arrays;
import java.util.Base64;
import javax.security.auth.DestroyFailedException;

/**
 * Gestor efímero de llave privada local (.key en Base64 PKCS#8). Reutilizado de
 * LocalPrivateKeySigner.java del proyecto original.
 *
 * Seguridad de memoria: - Solo guarda en memoria la RUTA (File) seleccionada
 * por el usuario, NUNCA los bytes secretos. - Cada vez que se firma una orden,
 * lee el archivo en SecretoSeguro (Read-Once), firma con SHA256withRSA y
 * sobrescribe TODOS los byte[] con ceros (Arrays.fill).
 */
/**
 *
 * @author endri
 */
public final class GestorLlavesLocal {

    private static final String ALGORITMO_RSA = "RSA";

    // Solo guardamos la referencia al archivo .key en disco (no contiene bytes secretos en RAM)
    private File archivoLlaveSeleccionado;

    public void establecerArchivoLlave(File archivo) {
        if (archivo == null || !archivo.isFile()) {
            throw new IllegalArgumentException("El archivo de llave privada (.key) no existe.");
        }
        this.archivoLlaveSeleccionado = archivo;
    }

    public File getArchivoLlaveSeleccionado() {
        return archivoLlaveSeleccionado;
    }

    public boolean tieneLlaveCargada() {
        return archivoLlaveSeleccionado != null && archivoLlaveSeleccionado.isFile();
    }

    public void limpiarSeleccion() {
        this.archivoLlaveSeleccionado = null;
    }

    /**
     * Firma la cadena canónica usando la llave privada actualmente seleccionada
     * y limpia de inmediato toda la memoria sensible.
     */
    public String firmarConLlaveActual(String cadenaCanonica)
            throws IOException, GeneralSecurityException {
        if (!tieneLlaveCargada()) {
            throw new IllegalStateException("Primero debes cargar tu archivo de llave privada (.key).");
        }
        return firmarYLimpiar(archivoLlaveSeleccionado, cadenaCanonica);
    }

    /**
     * Lee el archivo .key (Base64 PKCS#8), lo encapsula en SecretoSeguro
     * (Read-Once), firma con SHA256withRSA y borra todos los arreglos de bytes
     * con (byte) 0 en finally.
     */
    public static String firmarYLimpiar(File archivoKey, String cadenaCanonica)
            throws IOException, GeneralSecurityException {
        if (archivoKey == null || !archivoKey.isFile()) {
            throw new IllegalArgumentException("Se requiere un archivo de llave privada (.key) válido.");
        }
        if (cadenaCanonica == null || cadenaCanonica.isEmpty()) {
            throw new IllegalArgumentException("La cadena canónica a firmar no puede estar vacía.");
        }

        SecretoSeguro contenedorArchivo = null;
        byte[] bytesCrudos = null;
        byte[] bytesBase64Limpios = null;
        byte[] bytesPkcs8 = null;
        PrivateKey llavePrivada = null;

        try {
            // 1. Leemos los bytes del archivo .key y los metemos de inmediato en SecretoSeguro
            byte[] lecturaTemporal = Files.readAllBytes(archivoKey.toPath());
            try {
                contenedorArchivo = new SecretoSeguro(lecturaTemporal);
            } finally {
                // Borramos el arreglo temporal de lectura antes de seguir
                Arrays.fill(lecturaTemporal, (byte) 0);
            }

            // 2. Consumimos el secreto UNA SOLA VEZ (el arreglo interno de SecretoSeguro se llena de ceros)
            bytesCrudos = contenedorArchivo.consumirBytes();

            // 3. Quitamos espacios o saltos de línea directamente sobre byte[] (SIN crear ningún String)
            bytesBase64Limpios = quitarEspaciosBytes(bytesCrudos);

            // 4. Decodificamos Base64 directo desde byte[] a los bytes PKCS#8 de RSA
            bytesPkcs8 = Base64.getDecoder().decode(bytesBase64Limpios);

            // 5. Reconstruimos PrivateKey solo para este instante y firmamos con SHA256withRSA
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(bytesPkcs8);
            llavePrivada = KeyFactory.getInstance(ALGORITMO_RSA).generatePrivate(spec);

            return FirmaDigitalUtil.firmar(
                    cadenaCanonica.getBytes(StandardCharsets.UTF_8),
                    llavePrivada);

        } finally {
            // LIMPIEZA TOTAL DE MEMORIA: pase lo que pase, todos los bytes secretos se sobrescriben con 0
            SecretoSeguro.limpiarArreglo(bytesCrudos);
            SecretoSeguro.limpiarArreglo(bytesBase64Limpios);
            SecretoSeguro.limpiarArreglo(bytesPkcs8);
            if (contenedorArchivo != null) {
                contenedorArchivo.close();
            }
            destruirSilenciosamente(llavePrivada);
        }
    }

    // Elimina espacios, tabuladores y saltos de línea (\r, \n) sin convertir los bytes a String
    private static byte[] quitarEspaciosBytes(byte[] origen) {
        byte[] temp = new byte[origen.length];
        int escritos = 0;
        for (byte b : origen) {
            if (b != ' ' && b != '\t' && b != '\n' && b != '\r') {
                temp[escritos++] = b;
            }
        }
        byte[] resultado = Arrays.copyOf(temp, escritos);
        Arrays.fill(temp, (byte) 0);
        return resultado;
    }

    // Reutilizado de LocalPrivateKeySigner.destroyQuietly: intenta destruir la llave en memoria
    private static void destruirSilenciosamente(PrivateKey key) {
        if (key == null) {
            return;
        }
        try {
            if (!key.isDestroyed()) {
                key.destroy();
            }
        } catch (DestroyFailedException | UnsupportedOperationException ignored) {
            // En JDK 8 algunas implementaciones RSA no soportan destroy(); los byte[] ya fueron borrados.
        }
    }
}
