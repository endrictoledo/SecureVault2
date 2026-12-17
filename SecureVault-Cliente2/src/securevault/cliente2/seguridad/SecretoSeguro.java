/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.cliente2.seguridad;

import java.util.Arrays;

/**
 *
 * @author endri
 */
//Que es esto de secreto seguro? no entiendo
public final class SecretoSeguro implements AutoCloseable {

    //Por favor explícame de que se trata cada uno de estos datos y para que son
    private char[] datosChars;
    private byte[] datosBytes;
    private boolean consumido;

    //¿Por qué el constructor es así y para que?
    public SecretoSeguro(char[] secreto) {
        if (secreto == null) {
            throw new IllegalArgumentException("El secreto char[] no puede ser nulo.");
        }
        this.datosChars = Arrays.copyOf(secreto, secreto.length);
        this.datosBytes = null;
        this.consumido = false;
    }

    //Igualmente ¿Por qué hay otro constructor?
    public SecretoSeguro(byte[] secreto) {
        if (secreto == null) {
            throw new IllegalArgumentException("El secreto byte[] no puede ser nulo.");
        }
        this.datosBytes = Arrays.copyOf(secreto, secreto.length);
        this.datosChars = null;
        this.consumido = false;
    }

    //Igualmente quiero que me explíques el funcinoamiento de este método
    public synchronized char[] consumirChars() {
        asegurarDisponible();
        if (datosChars == null) {
            throw new IllegalStateException("Este SecretoSeguro almacena bytes, no caracteres.");
        }
        char[] copia = Arrays.copyOf(datosChars, datosChars.length);
        limpiar();
        return copia;
    }

    public synchronized byte[] consumirBytes() {
        asegurarDisponible();
        if (datosBytes == null) {
            throw new IllegalStateException("Este SecretoSeguro almacena caracteres, no bytes.");
        }
        byte[] copia = Arrays.copyOf(datosBytes, datosBytes.length);
        limpiar();
        return copia;
    }

    public synchronized boolean estaConsumido() {
        return consumido;
    }

    private void asegurarDisponible() {
        if (consumido) {
            throw new IllegalStateException(
                    "El secreto ya fue consumido o limpiado de memoria (patrón Read-Once).");
        }
    }

    private void limpiar() {
        if (datosChars != null) {
            Arrays.fill(datosChars, '\0');
            datosChars = null;
        }
        if (datosBytes != null) {
            Arrays.fill(datosBytes, (byte) 0);
            datosBytes = null;
        }
        consumido = true;
    }

    @Override
    public synchronized void close() {
        limpiar();
    }

    //¿Para que son estos métodos de apoyo? 
    public static void limpiarArreglo(char[] arreglo) {
        if (arreglo != null) {
            Arrays.fill(arreglo, '\0');
        }
    }

    public static void limpiarArreglo(byte[] arreglo) {
        if (arreglo != null) {
            Arrays.fill(arreglo, (byte) 0);
        }
    }

}
