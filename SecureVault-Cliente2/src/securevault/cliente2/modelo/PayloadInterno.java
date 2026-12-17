/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.cliente2.modelo;

import java.util.Map;

/**
 *
 * @author endri
 */
public class PayloadInterno {
    
    //Por favor explíca el por qué de estos datos ¿que representa cada uno?
    private String accion;
    private String token;
    private Map<String, String> datos;
    private String firmaDigital;

    public PayloadInterno() {
    }

    public PayloadInterno(String accion, String token, Map<String, String> datos, String firmaDigital) {
        this.accion = accion;
        this.token = token;
        this.datos = datos;
        this.firmaDigital = firmaDigital;
    }

    public String getAccion() {
        return accion;
    }

    public void setAccion(String accion) {
        this.accion = accion;
    }

    public String getToken() {
        return token;
    }

    public void setToken(String token) {
        this.token = token;
    }

    public Map<String, String> getDatos() {
        return datos;
    }

    public void setDatos(Map<String, String> datos) {
        this.datos = datos;
    }

    public String getFirmaDigital() {
        return firmaDigital;
    }

    public void setFirmaDigital(String firmaDigital) {
        this.firmaDigital = firmaDigital;
    }
    
    
}
