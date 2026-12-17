/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.cliente2.modelo;

/**
 *
 * @author endri
 */
public class TramaCliente {

    private String claveAesCifradaRSA;
    private String iv;
    private String payloadCifradoAES;

    public TramaCliente() {
    }

    public TramaCliente(String claveAesCifradaRSA, String iv, String payloadCifradoAES) {
        this.claveAesCifradaRSA = claveAesCifradaRSA;
        this.iv = iv;
        this.payloadCifradoAES = payloadCifradoAES;
    }

    public String getClaveAesCifradaRSA() {
        return claveAesCifradaRSA;
    }

    public void setClaveAesCifradaRSA(String claveAesCifradaRSA) {
        this.claveAesCifradaRSA = claveAesCifradaRSA;
    }

    public String getIv() {
        return iv;
    }

    public void setIv(String iv) {
        this.iv = iv;
    }

    public String getPayloadCifradoAES() {
        return payloadCifradoAES;
    }

    public void setPayloadCifradoAES(String payloadCifradoAES) {
        this.payloadCifradoAES = payloadCifradoAES;
    }
    
    
}
