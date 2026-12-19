/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.proxy2;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 *
 * @author endri
 */
public class TestConexionProxy {

    public static void main(String[] args) throws Exception {

        for (int i = 1; i <= 22; i++) {
            try (Socket socket = new Socket(Constantes.HOST_LOCAL, Constantes.PUERTO_PROXY); PrintWriter salida = new PrintWriter(
                    new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true); BufferedReader entrada = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8))) {
                salida.println("{\"prueba\":" + i + "}");
                System.out.println("Petición #" + i + " -> " + entrada.readLine());
            }
        }

//        System.out.println("Conectando al Proxy en 127.0.0.1:" + Constantes.PUERTO_PROXY + "...");
//        try (Socket socket = new Socket(Constantes.HOST_LOCAL, Constantes.PUERTO_PROXY); PrintWriter salida = new PrintWriter(
//                new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true); BufferedReader entrada = new BufferedReader(
//                new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8))) {
//
//            salida.println("{\"prueba\":\"hola_proxy\"}");
//            String respuesta = entrada.readLine();
//            System.out.println("Respuesta del Proxy: " + respuesta);
//        }
    }
}
